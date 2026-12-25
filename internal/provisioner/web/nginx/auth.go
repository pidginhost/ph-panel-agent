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
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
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
	if err := p.ensureAuthDir(tenant.Username, gid); err != nil {
		return nil, fmt.Errorf("prepare auth directory: %w", err)
	}
	for _, item := range planned {
		if _, err := provisioner.WriteGroupFileIfChanged(item.UserFile, item.body, 0o640, gid); err != nil {
			return nil, fmt.Errorf("write htpasswd %s: %w", item.UserFile, err)
		}
	}
	return protectedDirectoryEntries(planned), nil
}

// The nginx config tree is agent-owned. Require the same of both auth
// directories before publishing files by name under the config lock.
func (p *Provisioner) ensureAuthDir(username string, gid int) (retErr error) {
	root, err := tenantfs.OpenRoot(p.configDir)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()
	parent := root
	for _, part := range []struct {
		name  string
		mode  os.FileMode
		group int
	}{
		{".auth", 0o755, -1},
		{username, 0o750, gid},
	} {
		dir, err := parent.EnsureDir(part.name, part.mode)
		if err != nil {
			return err
		}
		defer func() { retErr = errors.Join(retErr, dir.Close()) }()
		info, err := dir.Stat()
		if err != nil {
			return err
		}
		if info.UID != os.Geteuid() || info.Mode.Perm()&0o022 != 0 {
			return fmt.Errorf("unsafe auth directory %s", dir.Path())
		}
		if part.group >= 0 && info.GID != part.group {
			if err := dir.Chown(-1, part.group); err != nil {
				return err
			}
		}
		// mkdir respects umask, including on the shared traversal path.
		if info.Mode != os.ModeDir|part.mode {
			if err := dir.Chmod(part.mode); err != nil {
				return err
			}
		}
		parent = dir
	}
	return nil
}

func (p *Provisioner) cleanupProtectedDirectoryFiles(tenant *provisioner.TenantInfo, keep map[string]struct{}) (retErr error) {
	root, err := tenantfs.OpenRoot(p.configDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open nginx config directory: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()
	dir, err := root.OpenPath(".auth", tenant.Username)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open auth directory: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()
	names, err := dir.ReadDirNames()
	if err != nil {
		return fmt.Errorf("read auth directory: %w", err)
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".htpasswd") {
			continue
		}
		if _, ok := keep[filepath.Join(dir.Path(), name)]; ok {
			continue
		}
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect stale htpasswd: %w", err)
		}
		if info.IsDir() {
			continue
		}
		if err := dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove stale htpasswd: %w", err)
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
	suffix := "-" + hex.EncodeToString(sum[:8]) + ".htpasswd"
	stem := safeAuthStem(domain)
	return stem[:min(len(stem), maxFileNameLen-len(suffix))] + suffix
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
