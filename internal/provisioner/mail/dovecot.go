package mail

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

const dovecotPasswdFile = "dovecot-users" // #nosec G101 -- filename, not a credential

// writeDovecotPasswd writes the Dovecot passwd-file with explicit
// per-mailbox uid/gid/home columns so Dovecot no longer relies on
// the static vmail identity. Format per line (Dovecot passwd-file):
//
//	user:password:uid:gid:gecos:home:shell:extra_fields
//
// Phase 6 columns:
//
//	user      = mailbox address (trimmed and lowercased before write)
//	password  = bcrypt hash with BLF-CRYPT scheme
//	uid       = owning tenant uid
//	gid       = owning tenant gid
//	gecos     = empty
//	home      = /home/<tenant>/Maildir/<domain>/<local>
//	shell     = empty
//	extra     = userdb_quota_rule=*:bytes=N userdb_quota_storage_size=N
//	            (optional; 2.3 reads the first, 2.4 only the second)
//
// ownerUID and ownerGID come from the tenant identity row resolved
// by the system provisioner. mailHomeBase is the tenant's home dir
// (`/home/<username>` in production), beneath which each mailbox
// keeps its own `Maildir/<domain>/<local>/` subtree so two mailboxes
// on the same tenant never share storage.
func writeDovecotPasswd(dataDir string, emails []provisioner.EmailInfo, ownerUID, ownerGID int, mailHomeBase string) (bool, error) {
	body, err := renderDovecotPasswd(emails, ownerUID, ownerGID, mailHomeBase)
	if err != nil {
		return false, err
	}
	return writeDovecotPasswdBody(dataDir, body)
}

// renderDovecotPasswd validates every mailbox before any tenant fragment
// changes. Otherwise a later tenant's aggregate rebuild could publish aliases
// left behind by a pass whose mailbox validation failed.
func renderDovecotPasswd(emails []provisioner.EmailInfo, ownerUID, ownerGID int, mailHomeBase string) (string, error) {
	homeBase := strings.TrimSpace(mailHomeBase)
	if len(emails) > 0 {
		var err error
		homeBase, err = normalizeMailHomeBase(homeBase)
		if err != nil {
			return "", fmt.Errorf("write dovecot-users: %w", err)
		}
		if ownerUID <= 0 || ownerGID <= 0 {
			return "", fmt.Errorf("write dovecot-users: owner uid/gid must be positive (got uid=%d gid=%d)", ownerUID, ownerGID)
		}
	}
	var sb strings.Builder
	for _, e := range emails {
		address, domain, local, err := parseMailboxAddress(e.Address)
		if err != nil {
			return "", fmt.Errorf("write dovecot-users: invalid address %q: %w", e.Address, err)
		}
		if !safeDovecotPasswordHash(e.PasswordHash) {
			return "", fmt.Errorf("write dovecot-users: invalid password hash for %q", address)
		}
		home := dovecotUserHome(homeBase, domain, local)
		var extra []string
		if e.QuotaBytes > 0 {
			// Dovecot 2.4 dropped quota_rule for quota_storage_size; one
			// row serves both versions, as each ignores the other field.
			extra = append(extra, fmt.Sprintf("userdb_quota_rule=*:bytes=%d userdb_quota_storage_size=%d", e.QuotaBytes, e.QuotaBytes))
		}
		if e.LoginSuspended {
			// The passdb field makes Dovecot's login processes refuse the
			// mailbox after a correct password, master-user logins included;
			// a wrong password still fails as a wrong password. LMTP reads
			// only the userdb fields, so delivery continues. Postfix SASL
			// ignores the field: suspended_logins refuses sending instead.
			extra = append(extra, "nologin=y")
		}
		fmt.Fprintf(&sb, "%s:%s:%d:%d::%s::%s\n", address, e.PasswordHash, ownerUID, ownerGID, home, strings.Join(extra, " "))
	}
	return sb.String(), nil
}

func writeDovecotPasswdBody(dataDir, body string) (bool, error) {
	dest := filepath.Join(dataDir, dovecotPasswdFile)
	if err := os.MkdirAll(dataDir, 0755); err != nil { // #nosec G301 -- dovecot reads this dir via its unprivileged user
		return false, fmt.Errorf("create mail data dir %s: %w", dataDir, err)
	}
	changed, err := atomicWriteFile(dest, []byte(body), 0640) // #nosec G306 -- group-readable for dovecot user
	if err != nil {
		return false, fmt.Errorf("write dovecot-users: %w", err)
	}
	return changed, nil
}

// splitAddress separates user@domain and returns the canonical
// lower-case address used as the passwd-file key. Validation is
// deliberately strict: a malformed address must not silently produce
// a path that escapes the tenant home or a row that Dovecot cannot
// key by the full address. Writers that render a mailbox into mail
// configuration use parseMailboxAddress, which adds the local-part and
// domain rules; lookups and cleanup of existing mailboxes keep this
// path-safety check alone so they still reach older addresses.
func splitAddress(addr string) (address, domain, local string, ok bool) {
	address = strings.ToLower(strings.TrimSpace(addr))
	if strings.Count(address, "@") != 1 {
		return "", "", "", false
	}
	local, domain, ok = strings.Cut(address, "@")
	if !ok || local == "" || domain == "" {
		return "", "", "", false
	}
	if local != strings.TrimSpace(local) || domain != strings.TrimSpace(domain) {
		return "", "", "", false
	}
	if !safeDovecotAddressSegment(local) || !safeDovecotAddressSegment(domain) {
		return "", "", "", false
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", "", "", false
	}
	return address, domain, local, true
}

func safeDovecotAddressSegment(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	if strings.ContainsAny(value, "/\\\x00:") {
		return false
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func safeDovecotPasswordHash(value string) bool {
	if value == "" || value != strings.TrimSpace(value) {
		return false
	}
	if strings.ContainsAny(value, ":\x00") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func normalizeMailHomeBase(homeBase string) (string, error) {
	homeBase = strings.TrimSpace(homeBase)
	if homeBase == "" {
		return "", fmt.Errorf("mail home base is empty")
	}
	if !filepath.IsAbs(homeBase) {
		return "", fmt.Errorf("mail home base must be absolute")
	}
	homeBase = filepath.Clean(homeBase)
	if homeBase == string(filepath.Separator) {
		return "", fmt.Errorf("mail home base must not be filesystem root")
	}
	return homeBase, nil
}

func dovecotUserHome(mailHomeBase, domain, local string) string {
	return filepath.Join(append([]string{mailHomeBase}, dovecotHomePath(domain, local)...)...)
}
