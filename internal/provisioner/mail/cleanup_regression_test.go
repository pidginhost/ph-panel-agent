package mail

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMailboxOperationsRefuseForeignDirectories(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create foreign-owned mailbox directories")
	}
	for _, entry := range []string{".Trash", ".Trash/cur", ".Trash/new", "cur", "new"} {
		for _, operation := range []string{"usage", "cleanup"} {
			t.Run(entry+"/"+operation, func(t *testing.T) {
				dataDir, tenantHome := t.TempDir(), t.TempDir()
				writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
				home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
				for _, sub := range []string{"cur", "new", ".Trash/cur", ".Trash/new"} {
					require.NoError(t, os.MkdirAll(filepath.Join(home, sub), 0o700))
				}
				foreign := filepath.Join(home, entry)
				messageDir := foreign
				folder := "INBOX"
				if entry == ".Trash" {
					messageDir = filepath.Join(foreign, "cur")
				}
				if entry != "cur" && entry != "new" {
					folder = "Trash"
				}
				require.NoError(t, os.WriteFile(filepath.Join(messageDir, "keep"), []byte("protected mail"), 0o600))
				handMailboxToOwner(t, tenantHome)
				// The tenant can rename a foreign directory inside its own home,
				// but cannot enter this directory or unlink its children.
				require.NoError(t, os.Chown(foreign, 0, 0))
				before := snapshotTree(t, foreign)
				p := NewProvisioner(nil, dataDir)

				var err error
				if operation == "usage" {
					_, err = p.MailboxUsage(context.Background(), "alice@example.com")
				} else {
					_, err = p.EmptyMailboxFolder(context.Background(), "alice@example.com", folder)
				}

				assert.ErrorContains(t, err, "not owned by the mailbox uid")
				assert.Equal(t, before, snapshotTree(t, foreign))
			})
		}
	}
}

func TestMailboxUsageSkipsFoldersWithLinkedMessageDirectories(t *testing.T) {
	for _, folder := range []string{"INBOX", "Trash"} {
		for _, sub := range []string{"cur", "new"} {
			t.Run(folder+"/"+sub, func(t *testing.T) {
				dataDir, tenantHome := t.TempDir(), t.TempDir()
				writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
				home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
				for _, dir := range []string{"cur", "new", ".Trash/cur", ".Trash/new", ".Safe/cur", ".Safe/new"} {
					require.NoError(t, os.MkdirAll(filepath.Join(home, dir), 0o700))
				}
				require.NoError(t, os.WriteFile(filepath.Join(home, ".Safe", "cur", "message"), []byte("safe"), 0o600))
				folderPath := home
				if folder != "INBOX" {
					folderPath = filepath.Join(home, "."+folder)
				}
				other := "new"
				if sub == "new" {
					other = "cur"
				}
				require.NoError(t, os.WriteFile(filepath.Join(folderPath, other, "discard"), []byte("partial count"), 0o600))
				outside := newOutsideTree(t, map[string]string{"secret": "outside mail"})
				require.NoError(t, os.Remove(filepath.Join(folderPath, sub)))
				require.NoError(t, os.Symlink(outside, filepath.Join(folderPath, sub)))
				handMailboxToOwner(t, tenantHome)
				p := NewProvisioner(nil, dataDir)

				usage, err := p.MailboxUsage(context.Background(), "alice@example.com")

				require.NoError(t, err)
				assert.Equal(t, uint64(1), usage.TotalMessages)
				assert.Equal(t, uint64(4), usage.TotalBytes)
				for _, counted := range usage.Folders {
					assert.NotEqual(t, folder, counted.Folder, "omit the entire unsafe folder, including partial counts")
				}
			})
		}
	}
}

func TestMailboxOperationsHonorCanceledEmptyMailbox(t *testing.T) {
	for _, exists := range []bool{false, true} {
		for _, operation := range []string{"usage", "cleanup"} {
			name := "missing/" + operation
			if exists {
				name = "empty/" + operation
			}
			t.Run(name, func(t *testing.T) {
				dataDir, tenantHome := t.TempDir(), t.TempDir()
				writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
				if exists {
					home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
					for _, sub := range []string{"cur", "new", ".Trash/cur", ".Trash/new"} {
						require.NoError(t, os.MkdirAll(filepath.Join(home, sub), 0o700))
					}
					handMailboxToOwner(t, tenantHome)
				}
				p := NewProvisioner(nil, dataDir)
				ctx, cancel := context.WithCancel(context.Background())
				cancel()

				var err error
				if operation == "usage" {
					_, err = p.MailboxUsage(ctx, "alice@example.com")
				} else {
					_, err = p.EmptyMailboxFolder(ctx, "alice@example.com", "Trash")
				}

				assert.ErrorIs(t, err, context.Canceled)
			})
		}
	}
}

func TestMailboxUsageIgnoresNonMaildirEntries(t *testing.T) {
	for _, entry := range []string{".file", ".Empty", ".OnlyCur", ".OnlyNew", ".NotADirectory/cur", ".NotADirectory/new"} {
		t.Run(entry, func(t *testing.T) {
			dataDir, tenantHome := t.TempDir(), t.TempDir()
			writeTestDovecotAggregate(t, dataDir, tenantHome, "alice@example.com")
			home := filepath.Join(tenantHome, "Maildir", "example.com", "alice", "Maildir")
			require.NoError(t, os.MkdirAll(filepath.Join(home, "cur"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(home, "cur", "message"), []byte("mail"), 0o600))
			switch entry {
			case ".file":
				require.NoError(t, os.WriteFile(filepath.Join(home, entry), []byte("metadata"), 0o600))
			case ".Empty":
				require.NoError(t, os.Mkdir(filepath.Join(home, entry), 0o700))
			case ".OnlyCur", ".OnlyNew":
				sub := "cur"
				if entry == ".OnlyNew" {
					sub = "new"
				}
				require.NoError(t, os.MkdirAll(filepath.Join(home, entry, sub), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(home, entry, sub, "message"), []byte("incomplete"), 0o600))
			default:
				for _, sub := range []string{"cur", "new"} {
					require.NoError(t, os.MkdirAll(filepath.Join(home, ".NotADirectory", sub), 0o700))
				}
				require.NoError(t, os.Remove(filepath.Join(home, entry)))
				require.NoError(t, os.WriteFile(filepath.Join(home, entry), nil, 0o600))
			}
			handMailboxToOwner(t, tenantHome)
			p := NewProvisioner(nil, dataDir)

			usage, err := p.MailboxUsage(context.Background(), "alice@example.com")

			require.NoError(t, err)
			assert.Equal(t, uint64(1), usage.TotalMessages)
			assert.Equal(t, uint64(4), usage.TotalBytes)
			require.Len(t, usage.Folders, 1)
			assert.Equal(t, "INBOX", usage.Folders[0].Folder)
		})
	}
}
