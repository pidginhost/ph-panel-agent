package mail_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

// Desired state is saved even when a provisioner fails. Reconcile therefore
// has no RemovedEmails on retry, and a restart also loses in-memory history.
func TestMailboxRemovalSurvivesFailedPass(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failure  string
		recreate bool
	}{
		{"mail stage skipped", "skipped", false},
		{"reload failed", "reload", false},
		{"storage cleanup failed", "storage", false},
		{"recreated after reload failure", "reload", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dataDir, home, legacy := t.TempDir(), t.TempDir(), t.TempDir()
			exec := newMockExec()
			p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(legacy))
			email := provisioner.EmailInfo{Address: "alice@example.com", PasswordHash: "$2y$10$hash"}
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: home, UID: 1001, GID: 1001,
				Domains: []provisioner.DomainInfo{{Name: "example.com"}}, Emails: []provisioner.EmailInfo{email},
			}
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			message := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "old")
			require.NoError(t, os.MkdirAll(filepath.Dir(message), 0o750))
			require.NoError(t, os.WriteFile(message, []byte("old mail"), 0o640))
			tenant.Emails, tenant.RemovedEmails = nil, []provisioner.EmailInfo{email}
			switch tc.failure {
			case "reload":
				exec.Register("systemctl", platform.CmdResult{ExitCode: 1}, nil)
			case "storage":
				require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(legacy, "example.com")))
			}
			if tc.failure != "skipped" {
				_, err = p.Provision(ctx, tenant)
				require.Error(t, err)
			}
			if tc.failure == "reload" {
				assert.FileExists(t, message, "a failed withdrawal must keep mail")
			}
			if tc.failure == "storage" {
				require.NoError(t, os.Remove(filepath.Join(legacy, "example.com")))
			}
			tenant.RemovedEmails = nil
			if tc.recreate {
				tenant.Emails = []provisioner.EmailInfo{email}
			}
			p = mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(legacy))
			_, err = p.Provision(ctx, tenant)
			require.NoError(t, err)
			assert.NoFileExists(t, message, "retry must finish the original deletion")
			if tc.recreate {
				require.NoError(t, os.MkdirAll(filepath.Dir(message), 0o750))
				require.NoError(t, os.WriteFile(message, []byte("new mailbox mail"), 0o640))
			}
			_, err = p.Provision(ctx, tenant)
			require.NoError(t, err, "cleanup is idempotent")
			if tc.recreate {
				assert.FileExists(t, message, "completed cleanup must not delete the recreated mailbox's mail")
			}
		})
	}
}

func TestMailboxRemovalRejectsInvalidHistoryBeforeDeleting(t *testing.T) {
	for _, history := range []string{"not-an-address\n", "alice@example.com\ninvalid\n"} {
		t.Run(history, func(t *testing.T) {
			dataDir, home := t.TempDir(), t.TempDir()
			td := filepath.Join(dataDir, "tenants", "alice")
			require.NoError(t, os.MkdirAll(td, 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(td, "pending-mailbox-removals"), []byte(history), 0o600))
			message := filepath.Join(home, "Maildir", "example.com", "alice", "Maildir", "cur", "old")
			require.NoError(t, os.MkdirAll(filepath.Dir(message), 0o750))
			require.NoError(t, os.WriteFile(message, []byte("mail"), 0o640))
			p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "alice", HomeDir: home, UID: 1001, GID: 1001,
				Domains: []provisioner.DomainInfo{{Name: "example.com"}},
			})
			require.Error(t, err)
			assert.FileExists(t, message)
			assert.NoFileExists(t, filepath.Join(dataDir, "passwd"))
		})
	}
}
