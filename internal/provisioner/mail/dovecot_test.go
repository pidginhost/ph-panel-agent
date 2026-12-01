package mail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestWriteDovecotPasswdEmitsPerMailboxHome(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{
		{Address: " Alice@Example.ORG ", PasswordHash: "{BLF-CRYPT}$2a$10$abc", QuotaBytes: 0},
		{Address: "bob@example.org", PasswordHash: "{BLF-CRYPT}$2a$10$def", QuotaBytes: 5 * 1024 * 1024 * 1024},
	}
	require.NoError(t, wroteErr(writeDovecotPasswd(dir, emails, 1001, 1001, "/home/tenant")))

	body, err := os.ReadFile(filepath.Join(dir, "dovecot-users"))
	require.NoError(t, err)
	got := string(body)

	assert.Contains(t, got, "alice@example.org:{BLF-CRYPT}$2a$10$abc:1001:1001::/home/tenant/Maildir/example.org/alice::\n")
	// Dovecot 2.3 reads quota_rule; 2.4 ignores it and reads only
	// quota_storage_size. Each version ignores the other's field.
	assert.Contains(t, got, "bob@example.org:{BLF-CRYPT}$2a$10$def:1001:1001::/home/tenant/Maildir/example.org/bob::userdb_quota_rule=*:bytes=5368709120 userdb_quota_storage_size=5368709120\n")
	assert.NotContains(t, got, "default_fields")
}

func TestWriteDovecotPasswdRejectsZeroOwnerIDs(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{{Address: "x@y.z", PasswordHash: "h"}}
	for _, tc := range []struct {
		name        string
		uid, gid    int
		homeBase    string
		errContains string
	}{
		{name: "zero uid", uid: 0, gid: 1001, homeBase: "/home/t", errContains: "owner uid/gid must be positive"},
		{name: "zero gid", uid: 1001, gid: 0, homeBase: "/home/t", errContains: "owner uid/gid must be positive"},
		{name: "empty home", uid: 1001, gid: 1001, homeBase: "", errContains: "mail home base is empty"},
		{name: "root home", uid: 1001, gid: 1001, homeBase: "/", errContains: "mail home base must not be filesystem root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := writeDovecotPasswd(dir, emails, tc.uid, tc.gid, tc.homeBase)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errContains)
		})
	}
}

func TestWriteDovecotPasswdRejectsRelativeHomeBase(t *testing.T) {
	dir := t.TempDir()
	emails := []provisioner.EmailInfo{{Address: "alice@example.org", PasswordHash: "h"}}
	_, err := writeDovecotPasswd(dir, emails, 1001, 1001, "home/alice")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mail home base must be absolute")
}

func TestWriteDovecotPasswdRejectsMalformedAddress(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		addr string
	}{
		{name: "empty", addr: ""},
		{name: "no at sign", addr: "no-at-sign"},
		{name: "empty local", addr: "@nolocal"},
		{name: "empty domain", addr: "nodomain@"},
		{name: "empty domain after trim", addr: "x@   "},
		{name: "multi at", addr: "x@y@example.org"},
		{name: "raw slash", addr: "x@y/z"},
		{name: "raw backslash", addr: `x@y\z`},
		{name: "encoded slash local", addr: "x%2fy@example.org"},
		{name: "encoded backslash domain", addr: "x@example%5c.org"},
		{name: "dot domain", addr: "x@."},
		{name: "dot dot domain", addr: "x@.."},
		{name: "local path traversal", addr: "../etc/passwd@example.org"},
		{name: "local leading dot", addr: ".x@example.org"},
		{name: "local trailing dot", addr: "x.@example.org"},
		{name: "colon delimiter", addr: "x:uid@example.org"},
		{name: "line break", addr: "x\n@example.org"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := writeDovecotPasswd(dir, []provisioner.EmailInfo{{Address: tc.addr, PasswordHash: "h"}}, 1001, 1001, "/home/t")
			require.Error(t, err, "expected reject for %q", tc.addr)
			assert.Contains(t, err.Error(), "invalid address")
		})
	}
}

func TestWriteDovecotPasswdRejectsUnsafePasswordHash(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		hash string
	}{
		{name: "empty", hash: ""},
		{name: "colon delimiter", hash: "{BLF-CRYPT}:hash"},
		{name: "line break", hash: "{BLF-CRYPT}hash\nmallory@example.org:x:1001:1001::/tmp::"},
		{name: "nul", hash: "hash\x00suffix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := writeDovecotPasswd(dir, []provisioner.EmailInfo{{Address: "alice@example.org", PasswordHash: tc.hash}}, 1001, 1001, "/home/t")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid password hash")
			if tc.hash != "" {
				assert.NotContains(t, err.Error(), tc.hash)
			}
		})
	}
}

func TestWriteDovecotPasswdEmptyListProducesEmptyFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, wroteErr(writeDovecotPasswd(dir, nil, 0, 0, "")))
	body, err := os.ReadFile(filepath.Join(dir, "dovecot-users"))
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(body)))
}
