package nginx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

const nginxLocationUnsafeChars = "?#;${}'\""

// nginx must fit the argument, closing quote and delimiter in its read buffer.
const maxAuthRealmTokenLen = 4096

var authRealmEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

func quoteAuthRealm(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("realm must be valid UTF-8")
	}
	// Validate before trimming so surrounding controls cannot evade rejection.
	if strings.ContainsRune(raw, '$') || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("realm must not contain $ or control characters")
	}
	realm := strings.TrimSpace(raw)
	if realm == "" {
		realm = "Protected Area"
	}
	// Quoting does not stop nginx from treating this value as an auth bypass.
	if realm == "off" {
		return "", fmt.Errorf("realm must not be off")
	}
	if len(realm) > maxAuthRealmTokenLen-2 {
		return "", fmt.Errorf("realm is too long for nginx")
	}
	// nginx copies the realm into a quoted HTTP header without escaping it.
	// Escape for that header first, then for the nginx configuration parser.
	quoted := `"` + authRealmEscaper.Replace(authRealmEscaper.Replace(realm)) + `"`
	if len(quoted) > maxAuthRealmTokenLen {
		return "", fmt.Errorf("realm is too long for nginx")
	}
	return quoted, nil
}

// protectedDirectoryFile is one protected directory: what the vhost renders
// for it and the htpasswd body behind its auth_basic_user_file.
type protectedDirectoryFile struct {
	protectedDirectoryData
	body []byte
}

// authDir is the root-owned directory, in the tenant group, holding a
// tenant's htpasswd files.
func authDir(configDir, username string) string {
	return filepath.Join(configDir, ".auth", username)
}

// planProtectedDirectories validates a domain's protected directories and
// returns what the vhost renders for each plus its htpasswd body, without
// touching the filesystem. The web provisioner writes the htpasswd files
// from this plan and RenderVHostWithDirs renders from it, so the web vhost
// and the SSL provisioner's TLS rewrite cannot disagree.
func planProtectedDirectories(configDir string, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) ([]protectedDirectoryFile, error) {
	if len(domain.ProtectedDirs) == 0 {
		return nil, nil
	}
	docRoot, err := provisioner.ResolveDocumentRoot(tenant.HomeDir, domain.DocumentRoot)
	if err != nil {
		return nil, fmt.Errorf("protected directories for %s: %w", domain.Name, err)
	}
	dir := authDir(configDir, tenant.Username)

	out := make([]protectedDirectoryFile, 0, len(domain.ProtectedDirs))
	for _, rule := range domain.ProtectedDirs {
		location, err := normalizeProtectedLocation(rule.Path)
		if err != nil {
			return nil, fmt.Errorf("protected directory %s: %w", domain.Name, err)
		}
		if err := validateProtectedDirectoryPath(docRoot, location); err != nil {
			return nil, fmt.Errorf("protected directory %s%s: %w", domain.Name, location, err)
		}
		if reservedLocationPath(location) {
			return nil, fmt.Errorf("protected directory %s%s: path is reserved for the agent", domain.Name, location)
		}
		if len(rule.Users) == 0 {
			return nil, fmt.Errorf("protected directory %s%s has no users", domain.Name, location)
		}
		body, err := htpasswdBody(rule.Users)
		if err != nil {
			return nil, fmt.Errorf("protected directory users: %w", err)
		}
		if _, err := quoteAuthRealm(rule.Realm); err != nil {
			return nil, fmt.Errorf("protected directory %s%s: %w", domain.Name, location, err)
		}
		item := protectedDirectoryData{
			LocationPath: location,
			ExactPath:    strings.TrimRight(location, "/"),
			PrefixPath:   location,
			Realm:        rule.Realm,
			UserFile:     filepath.Join(dir, authFileName(domain.Name, location)),
		}
		if item.ExactPath == "" {
			item.ExactPath = "/"
		}
		if item.PrefixPath != "/" && !strings.HasSuffix(item.PrefixPath, "/") {
			item.PrefixPath += "/"
		}
		out = append(out, protectedDirectoryFile{protectedDirectoryData: item, body: body})
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i].LocationPath) > len(out[j].LocationPath) })
	return out, nil
}

// protectedDirectoryEntries returns the vhost data of planned protected
// directories.
func protectedDirectoryEntries(planned []protectedDirectoryFile) []protectedDirectoryData {
	out := make([]protectedDirectoryData, 0, len(planned))
	for _, item := range planned {
		out = append(out, item.protectedDirectoryData)
	}
	return out
}

// writeProtectedDirectoryFiles writes the htpasswd file of every protected
// directory of domain and returns their vhost data. A file that already
// holds the planned users is left alone, and a changed one is replaced by
// rename, so nginx never reads a truncated user list.
//
// nginx workers read these files per request. They reach them through the
// tenant group, which holds the web server user (ensureWebServerTenantGroup)
// and no other tenant, so the hashes stay out of other tenants' reach.
func (p *Provisioner) writeProtectedDirectoryFiles(ctx context.Context, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) ([]protectedDirectoryData, error) {
	planned, err := planProtectedDirectories(p.configDir, tenant, domain)
	if err != nil || len(planned) == 0 {
		return nil, err
	}
	gid, err := p.tenantGroupID(ctx, tenant)
	if err != nil {
		return nil, err
	}
	dir := authDir(p.configDir, tenant.Username)
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil { // #nosec G301 -- nginx workers traverse it to every tenant's auth dir
		return nil, fmt.Errorf("create auth dir: %w", err)
	}
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create auth dir: %w", err)
	}
	// A negative gid (development, no tenant group) leaves the group as is.
	if err := os.Chown(dir, -1, gid); err != nil {
		return nil, fmt.Errorf("chown auth dir: %w", err)
	}
	if err := os.Chmod(dir, 0o750); err != nil { // #nosec G302 -- a directory: nginx workers traverse it through the tenant group
		return nil, fmt.Errorf("chmod auth dir: %w", err)
	}
	for _, item := range planned {
		if _, err := provisioner.WriteGroupFileIfChanged(item.UserFile, item.body, 0o640, gid); err != nil {
			return nil, fmt.Errorf("write htpasswd %s: %w", item.UserFile, err)
		}
	}
	return protectedDirectoryEntries(planned), nil
}

func (p *Provisioner) cleanupProtectedDirectoryFiles(tenant *provisioner.TenantInfo, keep map[string]struct{}) error {
	dir := authDir(p.configDir, tenant.Username)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read auth dir: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".htpasswd") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, ok := keep[path]; ok {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale htpasswd %s: %w", path, err)
		}
	}
	return nil
}

func normalizeProtectedLocation(raw string) (string, error) {
	path := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return "", fmt.Errorf("invalid path")
		}
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if clean == "." {
		clean = "/"
	}
	if clean != "/" && strings.HasSuffix(raw, "/") {
		clean += "/"
	}
	if strings.Contains(clean, "..") || strings.ContainsAny(clean, "\x00\r\n\t") {
		return "", fmt.Errorf("invalid path")
	}
	if strings.ContainsAny(clean, nginxLocationUnsafeChars) {
		return "", fmt.Errorf("path contains an unsafe character")
	}
	for _, r := range clean {
		if unicode.IsSpace(r) {
			return "", fmt.Errorf("path cannot contain whitespace")
		}
	}
	return clean, nil
}

func validateProtectedDirectoryPath(docRoot, location string) error {
	rel := strings.TrimPrefix(location, "/")
	target := filepath.Clean(filepath.Join(docRoot, filepath.FromSlash(rel)))
	root := filepath.Clean(docRoot)
	if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
		return fmt.Errorf("path escapes document root")
	}
	return nil
}

func htpasswdBody(users []provisioner.ProtectedDirectoryUserInfo) ([]byte, error) {
	var b strings.Builder
	for _, user := range users {
		name := strings.TrimSpace(user.Username)
		hash := strings.TrimSpace(user.PasswordHash)
		if name == "" || strings.ContainsAny(name, ":\r\n") {
			return nil, fmt.Errorf("invalid username")
		}
		if hash == "" || strings.ContainsAny(hash, "\r\n") {
			return nil, fmt.Errorf("invalid password hash")
		}
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(hash)
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

func authFileName(domain, location string) string {
	sum := sha256.Sum256([]byte(domain + "\x00" + location))
	return safeAuthStem(domain) + "-" + hex.EncodeToString(sum[:8]) + ".htpasswd"
}

func safeAuthStem(domain string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(domain) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.', r == '-':
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "domain"
	}
	return b.String()
}
