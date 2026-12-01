package mail

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMailboxUsageUsesDovecotPasswdHome(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	legacyVmailHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "Alice@Example.com")
	p := NewProvisioner(nil, dataDir, WithVmailHome(legacyVmailHome))
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message.eml"), []byte("body"), 0o640))
	legacyHome := filepath.Join(legacyVmailHome, "example.com", "alice")
	require.NoError(t, os.MkdirAll(filepath.Join(legacyHome, "cur"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(legacyHome, "cur", "wrong.eml"), []byte("legacy"), 0o640))
	handMailboxToOwner(t, tenantHome)

	usage, err := p.MailboxUsage(context.Background(), "Alice@Example.com")
	require.NoError(t, err)

	assert.Equal(t, "alice@example.com", usage.Address)
	assert.Equal(t, uint64(1), usage.TotalMessages)
	assert.Equal(t, uint64(4), usage.TotalBytes)
}

func TestEmptyMailboxFolderUsesDovecotPasswdHome(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	legacyVmailHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	p := NewProvisioner(nil, dataDir, WithVmailHome(legacyVmailHome))
	trash := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir", ".Trash")
	require.NoError(t, os.MkdirAll(filepath.Join(trash, "cur"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(trash, "new"), 0o750))
	messagePath := filepath.Join(trash, "cur", "message.eml")
	require.NoError(t, os.WriteFile(messagePath, []byte("old"), 0o640))
	handMailboxToOwner(t, tenantHome)

	result, err := p.EmptyMailboxFolder(context.Background(), "alice@example.com", "Trash")
	require.NoError(t, err)

	assert.Equal(t, uint64(1), result.RemovedMessages)
	require.NoFileExists(t, messagePath)
}

func TestCleanupMailboxRefusesSymlinkedPath(t *testing.T) {
	future := time.Now().Add(24 * time.Hour)
	for _, tc := range []struct {
		name    string
		link    []string
		message string
		cleanup func(p *Provisioner) error
	}{
		{name: "mailbox home", link: []string{"Maildir", "example.com", "alice"}, message: "Maildir/.Trash/cur/msg", cleanup: emptyTrash},
		{name: "maildir", link: []string{"Maildir", "example.com", "alice", "Maildir"}, message: ".Trash/cur/msg", cleanup: emptyTrash},
		{name: "tenant Maildir root", link: []string{"Maildir"}, message: "example.com/alice/Maildir/.Trash/cur/msg", cleanup: emptyTrash},
		{name: "folder", link: []string{"Maildir", "example.com", "alice", "Maildir", ".Trash"}, message: "cur/msg", cleanup: emptyTrash},
		{name: "folder cur", link: []string{"Maildir", "example.com", "alice", "Maildir", ".Trash", "cur"}, message: "msg", cleanup: emptyTrash},
		{name: "inbox cur", link: []string{"Maildir", "example.com", "alice", "Maildir", "cur"}, message: "msg", cleanup: func(p *Provisioner) error {
			_, err := p.DeleteMailboxMessagesOlderThan(context.Background(), "alice@example.com", "INBOX", future)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			tenantHome := t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			outside := newOutsideTree(t, map[string]string{tc.message: "another mailbox's mail"})
			plantSymlink(t, tenantHome, tc.link, outside)
			handMailboxToOwner(t, tenantHome)
			before := snapshotTree(t, outside)
			p := NewProvisioner(nil, dataDir, WithVmailHome(t.TempDir()))

			err := tc.cleanup(p)

			assert.ErrorContains(t, err, "unsafe symlink path")
			assert.Equal(t, before, snapshotTree(t, outside))
		})
	}
}

func emptyTrash(p *Provisioner) error {
	_, err := p.EmptyMailboxFolder(context.Background(), "alice@example.com", "Trash")
	return err
}

func TestMailboxUsageRefusesSymlinkedMailboxPath(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	outside := newOutsideTree(t, map[string]string{"Maildir/cur/msg": "another mailbox's mail"})
	plantSymlink(t, tenantHome, []string{"Maildir", "example.com", "alice"}, outside)
	p := NewProvisioner(nil, dataDir, WithVmailHome(t.TempDir()))

	_, err := p.MailboxUsage(context.Background(), "alice@example.com")

	assert.ErrorContains(t, err, "unsafe symlink path")
}

func TestMailboxUsageIgnoresLinkedFolders(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message.eml"), []byte("mine"), 0o600))
	outside := newOutsideTree(t, map[string]string{"cur/msg": "not mine", "new/msg": "not mine"})
	require.NoError(t, os.Symlink(outside, filepath.Join(home, ".Linked")))
	evil := filepath.Join(home, ".Evil")
	require.NoError(t, os.MkdirAll(filepath.Join(evil, "new"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(outside, "cur"), filepath.Join(evil, "cur")))
	handMailboxToOwner(t, tenantHome)
	p := NewProvisioner(nil, dataDir, WithVmailHome(t.TempDir()))

	usage, err := p.MailboxUsage(context.Background(), "alice@example.com")

	require.NoError(t, err)
	assert.Equal(t, uint64(1), usage.TotalMessages)
	assert.Equal(t, uint64(4), usage.TotalBytes)
	folders := make([]string, 0, len(usage.Folders))
	for _, folder := range usage.Folders {
		folders = append(folders, folder.Folder)
	}
	assert.Equal(t, []string{"INBOX"}, folders)
}

func TestCleanupMailboxRefusesMaildirOwnedByAnotherUID(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	uid, gid := testMailboxOwner()
	writeTestDovecotAggregateAs(t, dataDir, tenantHome, "alice@example.com", uid+1, gid)
	trash := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir", ".Trash")
	require.NoError(t, os.MkdirAll(filepath.Join(trash, "cur"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(trash, "new"), 0o700))
	messagePath := filepath.Join(trash, "cur", "message.eml")
	require.NoError(t, os.WriteFile(messagePath, []byte("someone else's"), 0o600))
	handMailboxToOwner(t, tenantHome)
	p := NewProvisioner(nil, dataDir, WithVmailHome(t.TempDir()))

	_, err := p.EmptyMailboxFolder(context.Background(), "alice@example.com", "Trash")
	assert.ErrorContains(t, err, "is owned by uid")
	_, err = p.MailboxUsage(context.Background(), "alice@example.com")
	assert.ErrorContains(t, err, "is owned by uid")
	require.FileExists(t, messagePath)
}

func TestDeleteMailboxMessagesOlderThanKeepsNewerAndSpecialEntries(t *testing.T) {
	dataDir := t.TempDir()
	tenantHome := t.TempDir()
	writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
	home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "new"), 0o700))
	oldPath := filepath.Join(home, "cur", "old.eml")
	newPath := filepath.Join(home, "new", "new.eml")
	require.NoError(t, os.WriteFile(oldPath, []byte("old"), 0o600))
	require.NoError(t, os.WriteFile(newPath, []byte("new"), 0o600))
	past := time.Now().Add(-48 * time.Hour)
	require.NoError(t, os.Chtimes(oldPath, past, past))
	outside := newOutsideTree(t, map[string]string{"secret": "outside"})
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "cur", "link.eml")))
	handMailboxToOwner(t, tenantHome)
	before := snapshotTree(t, outside)
	p := NewProvisioner(nil, dataDir, WithVmailHome(t.TempDir()))

	result, err := p.DeleteMailboxMessagesOlderThan(context.Background(), "alice@example.com", "INBOX", time.Now().Add(-24*time.Hour))

	require.NoError(t, err)
	assert.Equal(t, uint64(1), result.RemovedMessages)
	assert.Equal(t, uint64(3), result.RemovedBytes)
	require.NoFileExists(t, oldPath)
	require.FileExists(t, newPath)
	_, err = os.Lstat(filepath.Join(home, "cur", "link.eml"))
	require.NoError(t, err, "a symlink is not a message and is left alone")
	assert.Equal(t, before, snapshotTree(t, outside))
	assert.Equal(t, uint64(1), result.Usage.TotalMessages)
}
