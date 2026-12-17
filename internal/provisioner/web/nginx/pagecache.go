package nginx

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- nginx names cache files by the MD5 of the key; not used for security
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// DefaultPageCacheDir holds one nginx page cache directory per tenant. It is
// outside every home and jail: nginx creates and owns each tenant leaf.
const DefaultPageCacheDir = "/var/cache/nginx/phpanel"

// pageCacheKey is the fastcgi_cache_key of every vhost. Purges parse it, so
// its fields are separated by a character no host or method contains.
const pageCacheKey = "$scheme|$request_method|$host|$request_uri"

// pageCacheHTTPFile holds the bypass rules shared by every cached vhost.
const pageCacheHTTPFile = "phpanel-page-cache.conf"

// pageCacheHTTPConfig marks requests the page cache must neither answer nor
// store: logged-in, commenting, cart and session cookies, admin and API
// paths, shop pages and any query string. Authorization and methods other
// than GET and HEAD are handled in the vhost and by fastcgi_cache_methods.
const pageCacheHTTPConfig = `# Managed by phpanel-agent. Included in nginx http {} context.
map $http_cookie $ph_cache_cookie {
    default 0;
    "~*(wordpress_logged_in|wordpress_sec_|wp-postpass|comment_author|woocommerce_items_in_cart|woocommerce_cart_hash|wp_woocommerce_session|edd_items_in_cart|edd_cart|PHPSESSID)" 1;
}
map $request_uri $ph_cache_uri {
    default 0;
    "~*/(wp-admin/|wp-login\.php|xmlrpc\.php|wp-json/|wp-cron\.php)" 1;
    "~*/(cart|checkout|my-account)(/|$)" 1;
}
map $args $ph_cache_args {
    default 1;
    "" 0;
}
map "$ph_cache_cookie$ph_cache_uri$ph_cache_args" $ph_cache_skip {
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

// writeTenantPageCacheConfig declares the tenant's cache zone when one of
// its vhosts uses it and removes the declaration otherwise. nginx creates
// the tenant directory itself, owned by its worker user; the agent only
// provides the root-owned base.
func (p *Provisioner) writeTenantPageCacheConfig(change *ConfigChange, tenant *provisioner.TenantInfo) (bool, error) {
	path := pageCacheConfigPath(p.configDir, tenant.Username)
	if !provisioner.TenantPageCache(tenant) {
		removed, err := change.Remove(path)
		if err != nil {
			return false, fmt.Errorf("remove page cache config: %w", err)
		}
		return removed, nil
	}
	dir, err := tenantPageCacheDir(p.pageCacheDir, tenant.Username)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(p.pageCacheDir, 0o711); err != nil { // #nosec G301 -- nginx workers traverse the base to their tenant leaves; listing is denied
		return false, fmt.Errorf("create page cache base: %w", err)
	}
	conf := fmt.Sprintf("# Managed by phpanel-agent. Included in nginx http {} context.\n"+
		"fastcgi_cache_path %s levels=1:2 keys_zone=%s:%s max_size=%d inactive=60m use_temp_path=off;\n",
		dir, provisioner.PageCacheZone(tenant.Username), pageCacheZoneSize, tenant.Limits.PageCacheMaxBytes)
	return change.Write(path, []byte(conf), 0o644)
}

// removeTenantPageCache deletes the tenant's cached pages. Call it only once
// nginx no longer loads a zone for the directory.
func (p *Provisioner) removeTenantPageCache(username string) error {
	dir, err := tenantPageCacheDir(p.pageCacheDir, username)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove page cache %s: %w", dir, err)
	}
	return nil
}

// PurgePageCache deletes cached pages of the tenant: every page when
// domains and urls are empty, else the pages of each domain and the names
// below it, and the given URLs. It returns how many entries it deleted.
// nginx answers the next request for a deleted entry from PHP.
func (p *Provisioner) PurgePageCache(username string, domains, urls []string) (int, error) {
	dir, err := tenantPageCacheDir(p.pageCacheDir, username)
	if err != nil {
		return 0, err
	}
	hosts := make([]string, 0, len(domains))
	for _, d := range domains {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if err := validateHostname(host); err != nil {
			return 0, fmt.Errorf("%w: domain %q: %w", ErrInvalidPurge, d, err)
		}
		hosts = append(hosts, host)
	}
	names := make(map[string]bool)
	for _, raw := range urls {
		keys, err := pageCacheURLKeys(raw)
		if err != nil {
			return 0, err
		}
		for _, key := range keys {
			names[pageCacheFileName(key)] = true
		}
	}
	all := len(hosts) == 0 && len(names) == 0

	// Only nginx writes below the base, but resolve within it anyway.
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("open page cache: %w", err)
	}
	defer func() { _ = root.Close() }()

	removed := 0
	walkErr := fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		// Finished entries are named by the key's MD5; other names are
		// nginx temporary files still being written.
		if !d.Type().IsRegular() || !isPageCacheFileName(d.Name()) {
			return nil
		}
		drop := all || names[d.Name()]
		if !drop && len(hosts) > 0 {
			host, err := pageCacheEntryHost(root, path)
			if err != nil {
				return err
			}
			drop = hostMatches(host, hosts)
		}
		if !drop {
			return nil
		}
		if err := root.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
		removed++
		return nil
	})
	if walkErr != nil {
		return removed, fmt.Errorf("purge page cache: %w", walkErr)
	}
	return removed, nil
}

// pageCacheURLKeys returns the cache keys a URL can be stored under: both
// schemes and both cached methods, with nginx's lowercase $host.
func pageCacheURLKeys(raw string) ([]string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: url %q: %w", ErrInvalidPurge, raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("%w: url %q: need an http or https URL with a host", ErrInvalidPurge, raw)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if err := validateHostname(host); err != nil {
		return nil, fmt.Errorf("%w: url %q: %w", ErrInvalidPurge, raw, err)
	}
	var keys []string
	for _, scheme := range []string{"http", "https"} {
		for _, method := range []string{"GET", "HEAD"} {
			keys = append(keys, scheme+"|"+method+"|"+host+"|"+u.RequestURI())
		}
	}
	return keys, nil
}

// pageCacheFileName is the levels=1:2 path nginx stores a key at.
func pageCacheFileName(key string) string {
	sum := md5.Sum([]byte(key)) // #nosec G401 -- nginx's cache file naming, not a security use
	return hex.EncodeToString(sum[:])
}

func isPageCacheFileName(name string) bool {
	if len(name) != 32 {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil && strings.ToLower(name) == name
}

// pageCacheEntryHeadLimit bounds the read of an entry's header. nginx's
// binary header is well under 1 KiB; the key's host comes right after it.
const pageCacheEntryHeadLimit = 4096

// pageCacheEntryHost reads the host from the "KEY: " line nginx writes
// after an entry's binary header. An entry without one matches no host.
func pageCacheEntryHost(root *os.Root, path string) (string, error) {
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	head := make([]byte, pageCacheEntryHeadLimit)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return pageCacheKeyHost(head[:n]), nil
}

// pageCacheKeyHost extracts the host field of the key line in an entry head.
func pageCacheKeyHost(head []byte) string {
	_, rest, ok := bytes.Cut(head, []byte("\nKEY: "))
	if !ok {
		return ""
	}
	fields := strings.SplitN(string(rest), "|", 4)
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
