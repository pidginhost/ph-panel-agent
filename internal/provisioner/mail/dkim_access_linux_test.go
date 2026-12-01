//go:build linux

package mail_test

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

func dkimSignerIDs(t *testing.T) (int, int) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("key ownership needs root")
	}
	owner, err := user.Lookup("opendkim")
	if err != nil {
		t.Skip("opendkim user not installed")
	}
	group, err := user.LookupGroup("_rspamd")
	if err != nil {
		t.Skip("_rspamd group not installed")
	}
	uid, err := strconv.Atoi(owner.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(group.Gid)
	require.NoError(t, err)
	return uid, gid
}

func requireAccess(t *testing.T, path string, uid, gid int, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st := info.Sys().(*syscall.Stat_t)
	assert.Equal(t, uid, int(st.Uid), path)
	assert.Equal(t, gid, int(st.Gid), path)
	assert.Equal(t, mode, info.Mode().Perm(), path)
}

// rspamd reads signing keys through its group; the owner stays opendkim so
// an older agent's OpenDKIM can still sign after a rollback. Every pass puts
// drifted ownership and modes back.
func TestDKIMKeysReadableBySignerGroup(t *testing.T) {
	uid, gid := dkimSignerIDs(t)
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
		Emails:  []provisioner.EmailInfo{{Address: "x@example.com", PasswordHash: "{SHA512-CRYPT}hashx"}},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	dir := filepath.Join(dataDir, "dkim", "example.com")
	key := filepath.Join(dir, "phpanel.private")
	requireAccess(t, dir, uid, gid, 0o750)
	requireAccess(t, key, uid, gid, 0o640)

	require.NoError(t, os.Chown(key, 0, 0))
	require.NoError(t, os.Chmod(key, 0o644))
	require.NoError(t, os.Chmod(dir, 0o755))
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	requireAccess(t, dir, uid, gid, 0o750)
	requireAccess(t, key, uid, gid, 0o640)
}

// The key directory belongs to the opendkim user, which could swap the key
// for a link. Root must not follow it to change another file's access.
func TestDKIMKeyAccessRefusesSymlinkedKey(t *testing.T) {
	dkimSignerIDs(t)
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
		Emails:  []provisioner.EmailInfo{{Address: "x@example.com", PasswordHash: "{SHA512-CRYPT}hashx"}},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	outside := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(outside, []byte("not a key"), 0o600))
	key := filepath.Join(dataDir, "dkim", "example.com", "phpanel.private")
	require.NoError(t, os.Remove(key))
	require.NoError(t, os.Symlink(outside, key))

	tenant.Emails = append(tenant.Emails, provisioner.EmailInfo{Address: "y@example.com", PasswordHash: "{SHA512-CRYPT}hashy"})
	_, err = p.Provision(context.Background(), tenant)
	require.Error(t, err)
	requireAccess(t, outside, 0, 0, 0o600)
}
