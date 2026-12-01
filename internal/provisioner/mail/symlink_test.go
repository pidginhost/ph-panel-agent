package mail

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// The agent runs as root and every path below a tenant home is under tenant
// control. These tests plant a symlink where mail storage belongs, pointing
// at a directory outside the home, and require that no root operation
// creates, writes, removes, chowns or chmods anything behind that link.

type entrySnapshot struct {
	mode    os.FileMode
	uid     uint32
	gid     uint32
	content string
}

func snapshotTree(t *testing.T, root string) map[string]entrySnapshot {
	t.Helper()
	snap := map[string]entrySnapshot{}
	require.NoError(t, filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		require.NoError(t, err)
		info, err := os.Lstat(path)
		require.NoError(t, err)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		entry := entrySnapshot{mode: info.Mode(), uid: st.Uid, gid: st.Gid}
		if info.Mode().IsRegular() {
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			entry.content = string(body)
		}
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		snap[rel] = entry
		return nil
	}))
	return snap
}

// newOutsideTree returns a directory outside every tenant home holding one
// file, with fixed modes so a stray chmod is visible.
func newOutsideTree(t *testing.T, files map[string]string) string {
	t.Helper()
	outside := t.TempDir()
	require.NoError(t, os.Chmod(outside, 0o755))
	for name, body := range files {
		path := filepath.Join(outside, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
	}
	return outside
}

// plantSymlink replaces home/<link...> with a symlink to target.
func plantSymlink(t *testing.T, home string, link []string, target string) {
	t.Helper()
	path := filepath.Join(append([]string{home}, link...)...)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.Symlink(target, path))
}

func newSymlinkTestProvisioner(t *testing.T) *Provisioner {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.Register("postmap", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	return NewProvisioner(exec, t.TempDir(), WithVmailHome(t.TempDir()))
}

func symlinkTestTenant(home string, emails ...provisioner.EmailInfo) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  home,
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails:   emails,
	}
}

// expectedTenantOwner is who the agent can make a file belong to: root hands
// it to the tenant, an unprivileged test run keeps its own identity.
func expectedTenantOwner(uid, gid int) (uint32, uint32) {
	if os.Geteuid() == 0 {
		return uint32(uid), uint32(gid)
	}
	return uint32(os.Getuid()), uint32(os.Getgid())
}

var (
	autoresponderEmail = provisioner.EmailInfo{
		Address:              "alice@example.com",
		PasswordHash:         "$2y$10$hash",
		AutoresponderEnabled: true,
		AutoresponderSubject: "Away",
		AutoresponderBody:    "Back soon.",
	}
	filterEmail = provisioner.EmailInfo{
		Address:      "alice@example.com",
		PasswordHash: "$2y$10$hash",
		Filters: []provisioner.MailFilterInfo{
			{ID: "f1", Enabled: true, Field: "subject", Operator: "contains", Value: "x", Action: "discard"},
		},
	}
	plainEmail = provisioner.EmailInfo{
		Address:      "alice@example.com",
		PasswordHash: "$2y$10$hash",
	}
)

func TestProvisionRefusesSymlinkedPathForManagedSieve(t *testing.T) {
	for _, tc := range []struct {
		name  string
		link  []string
		email provisioner.EmailInfo
	}{
		{name: "autoresponder, mailbox home", link: []string{"Maildir", "example.com", "alice"}, email: autoresponderEmail},
		{name: "filters, mailbox home", link: []string{"Maildir", "example.com", "alice"}, email: filterEmail},
		{name: "autoresponder, domain dir", link: []string{"Maildir", "example.com"}, email: autoresponderEmail},
		{name: "filters, Maildir root", link: []string{"Maildir"}, email: filterEmail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			outside := newOutsideTree(t, map[string]string{"keep": "outside"})
			plantSymlink(t, home, tc.link, outside)
			before := snapshotTree(t, outside)

			_, err := newSymlinkTestProvisioner(t).Provision(context.Background(), symlinkTestTenant(home, tc.email))

			assert.ErrorContains(t, err, "unsafe symlink path")
			assert.Equal(t, before, snapshotTree(t, outside))
		})
	}
}

func TestProvisionLeavesSieveBehindSymlinkedMailboxHome(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tenant func(home string) *provisioner.TenantInfo
	}{
		{name: "features disabled", tenant: func(home string) *provisioner.TenantInfo {
			return symlinkTestTenant(home, plainEmail)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			outside := newOutsideTree(t, map[string]string{
				managedSieveFile:       "outside autoresponder",
				managedFilterSieveFile: "outside filters",
			})
			plantSymlink(t, home, []string{"Maildir", "example.com", "alice"}, outside)
			before := snapshotTree(t, outside)

			_, err := newSymlinkTestProvisioner(t).Provision(context.Background(), tc.tenant(home))

			assert.ErrorContains(t, err, "unsafe symlink path")
			assert.Equal(t, before, snapshotTree(t, outside))
		})
	}
}

// A removed mailbox's storage is deleted like deprovision deletes a domain
// tree: a link at the mailbox entry is unlinked, never followed, and a link
// above it fails the pass without touching its target.
func TestProvisionRemovesRemovedMailboxStorageWithoutFollowingLinks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		link    []string
		wantErr bool
	}{
		{name: "mailbox home", link: []string{"Maildir", "example.com", "alice"}},
		{name: "domain dir", link: []string{"Maildir", "example.com"}, wantErr: true},
		{name: "Maildir root", link: []string{"Maildir"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			outside := newOutsideTree(t, map[string]string{
				"keep":                            "outside",
				managedSieveFile:                  "outside autoresponder",
				"example.com/alice/Maildir/cur/m": "outside mail",
			})
			plantSymlink(t, home, tc.link, outside)
			before := snapshotTree(t, outside)
			tenant := symlinkTestTenant(home)
			tenant.RemovedEmails = []provisioner.EmailInfo{plainEmail}

			_, err := newSymlinkTestProvisioner(t).Provision(context.Background(), tenant)

			if tc.wantErr {
				assert.ErrorContains(t, err, "unsafe symlink path")
			} else {
				require.NoError(t, err)
				_, err = os.Lstat(filepath.Join(append([]string{home}, tc.link...)...))
				assert.ErrorIs(t, err, fs.ErrNotExist, "the planted link itself is removed")
			}
			assert.Equal(t, before, snapshotTree(t, outside))
		})
	}
}

func TestProvisionReplacesSymlinkedSieveFileWithoutFollowingIt(t *testing.T) {
	home := t.TempDir()
	outside := newOutsideTree(t, map[string]string{"target.sieve": "outside"})
	plantSymlink(t, home, []string{"Maildir", "example.com", "alice", managedSieveFile}, filepath.Join(outside, "target.sieve"))
	before := snapshotTree(t, outside)

	_, err := newSymlinkTestProvisioner(t).Provision(context.Background(), symlinkTestTenant(home, autoresponderEmail))

	require.NoError(t, err)
	assert.Equal(t, before, snapshotTree(t, outside))
	script := filepath.Join(home, "Maildir", "example.com", "alice", managedSieveFile)
	info, err := os.Lstat(script)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "managed sieve must be a regular file, not the planted link")
}

func TestProvisionHandsManagedSievePathToTenant(t *testing.T) {
	home := t.TempDir()

	_, err := newSymlinkTestProvisioner(t).Provision(context.Background(), symlinkTestTenant(home, autoresponderEmail))
	require.NoError(t, err)

	wantUID, wantGID := expectedTenantOwner(1001, 1001)
	for _, rel := range []string{
		"Maildir",
		"Maildir/example.com",
		"Maildir/example.com/alice",
		"Maildir/example.com/alice/" + managedSieveFile,
	} {
		info, err := os.Lstat(filepath.Join(home, filepath.FromSlash(rel)))
		require.NoError(t, err, rel)
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, wantUID, st.Uid, rel)
		assert.Equal(t, wantGID, st.Gid, rel)
	}
	info, err := os.Lstat(filepath.Join(home, "Maildir", "example.com", "alice", managedSieveFile))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
}

func TestDeprovisionRefusesSymlinkedTenantMaildir(t *testing.T) {
	home := t.TempDir()
	outside := newOutsideTree(t, map[string]string{"example.com/alice/Maildir/cur/msg": "outside mail"})
	plantSymlink(t, home, []string{"Maildir"}, outside)
	before := snapshotTree(t, outside)
	tenant := symlinkTestTenant(home)
	tenant.Domains = []provisioner.DomainInfo{{Name: "example.com"}}

	_, err := newSymlinkTestProvisioner(t).Deprovision(context.Background(), tenant)

	assert.ErrorContains(t, err, "unsafe symlink path")
	assert.Equal(t, before, snapshotTree(t, outside))
}

func TestDeprovisionUnlinksSymlinkedDomainStorage(t *testing.T) {
	home := t.TempDir()
	site := filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(site, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(site, "index.html"), []byte("site"), 0o600))
	plantSymlink(t, home, []string{"Maildir", "example.com"}, site)
	tenant := symlinkTestTenant(home)
	tenant.Domains = []provisioner.DomainInfo{{Name: "example.com"}}

	_, err := newSymlinkTestProvisioner(t).Deprovision(context.Background(), tenant)

	require.NoError(t, err)
	_, err = os.Lstat(filepath.Join(home, "Maildir", "example.com"))
	assert.True(t, os.IsNotExist(err), "the planted link itself is removed")
	body, err := os.ReadFile(filepath.Join(site, "index.html"))
	require.NoError(t, err)
	assert.Equal(t, "site", string(body))
}

func TestDeprovisionUnlinksStorageWithMailboxRows(t *testing.T) {
	for _, tc := range []struct {
		name string
		link []string
	}{
		{name: "domain", link: []string{"Maildir", "example.com"}},
		{name: "mailbox home", link: []string{"Maildir", "example.com", "alice"}},
	} {
		for _, removed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/removed=%t", tc.name, removed), func(t *testing.T) {
				home := t.TempDir()
				p := newSymlinkTestProvisioner(t)
				tenant := symlinkTestTenant(home, plainEmail)
				_, err := p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				if removed {
					tenant.Emails, tenant.RemovedEmails = nil, tenant.Emails
				}
				outside := newOutsideTree(t, map[string]string{"keep": "outside"})
				plantSymlink(t, home, tc.link, outside)
				before := snapshotTree(t, outside)

				_, err = p.Deprovision(context.Background(), tenant)

				require.NoError(t, err)
				assert.Equal(t, before, snapshotTree(t, outside))
				_, err = os.Lstat(filepath.Join(home, "Maildir", "example.com"))
				assert.ErrorIs(t, err, fs.ErrNotExist)
				require.NoDirExists(t, p.tenantDir(tenant.Username))
				passwd, err := os.ReadFile(filepath.Join(p.dataDir, "passwd"))
				require.NoError(t, err)
				assert.NotContains(t, string(passwd), plainEmail.Address)
				_, err = p.Deprovision(context.Background(), tenant)
				require.NoError(t, err, "deprovision must be safe to retry")
			})
		}
	}
}

func TestManagedSieveOwnershipRepairReplacesInode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise tenant ownership repair")
	}
	for _, tc := range []struct {
		name string
		uid  int
		gid  int
	}{
		{name: "foreign owner", uid: 0, gid: 1001},
		{name: "wrong group", uid: 1001, gid: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant := symlinkTestTenant(t.TempDir(), autoresponderEmail)
			p := newSymlinkTestProvisioner(t)
			_, err := p.writeManagedSieveScript(tenant, autoresponderEmail)
			require.NoError(t, err)
			path := filepath.Join(tenant.HomeDir, "Maildir", "example.com", "alice", managedSieveFile)
			require.NoError(t, os.Chown(path, tc.uid, tc.gid))
			// Keep the old inode alive. A tenant can add a hard link to it
			// after any link-count check, so repair must never chown it.
			old, err := os.Open(path)
			require.NoError(t, err)
			defer old.Close()
			before, err := old.Stat()
			require.NoError(t, err)

			changed, err := p.writeManagedSieveScript(tenant, autoresponderEmail)

			require.NoError(t, err)
			assert.True(t, changed, "ownership repair is real drift")
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.False(t, os.SameFile(before, after), "replace the entry without mutating an existing inode")
			oldInfo, err := old.Stat()
			require.NoError(t, err)
			oldOwner := oldInfo.Sys().(*syscall.Stat_t)
			assert.EqualValues(t, tc.uid, oldOwner.Uid)
			assert.EqualValues(t, tc.gid, oldOwner.Gid)
			newOwner := after.Sys().(*syscall.Stat_t)
			assert.EqualValues(t, tenant.UID, newOwner.Uid)
			assert.EqualValues(t, tenant.GID, newOwner.Gid)
			changed, err = p.writeManagedSieveScript(tenant, autoresponderEmail)
			require.NoError(t, err)
			assert.False(t, changed, "the repaired script must converge")
		})
	}
}

func TestDeprovisionValidatesMailboxRowsBeforeRemoval(t *testing.T) {
	for _, removed := range []bool{false, true} {
		t.Run(fmt.Sprintf("removed=%t", removed), func(t *testing.T) {
			p := newSymlinkTestProvisioner(t)
			tenant := symlinkTestTenant(t.TempDir(), plainEmail)
			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			tenant.Emails[0].Address = "../outside@example.com"
			if removed {
				tenant.Emails, tenant.RemovedEmails = nil, tenant.Emails
			}

			_, err = p.Deprovision(context.Background(), tenant)

			require.ErrorContains(t, err, "invalid email address")
			require.DirExists(t, p.tenantDir(tenant.Username))
		})
	}
}
