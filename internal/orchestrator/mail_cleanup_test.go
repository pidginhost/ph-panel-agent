package orchestrator_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

// The last mailbox's failed deletion must still schedule mail after desired
// state has been saved with no mail resources, including after a restart.
func TestReconcileFinishesLastMailboxRemoval(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "mail stage skipped", true: "reload failed"}[failed], func(t *testing.T) {
			ctx := context.Background()
			dataDir, homes := t.TempDir(), t.TempDir()
			exec := platform.NewMockExecutor()
			exec.Register("postmap", platform.CmdResult{}, nil)
			exec.Register("systemctl", platform.CmdResult{}, nil)
			p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(t.TempDir()))
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: filepath.Join(homes, "alice"), UID: 1001, GID: 1001,
				Domains: []provisioner.DomainInfo{{Name: "example.com"}},
				Emails:  []provisioner.EmailInfo{{Address: "alice@example.com", PasswordHash: "$2y$10$hash"}},
			}
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			message := filepath.Join(tenant.HomeDir, "Maildir", "example.com", "alice", "Maildir", "cur", "old")
			require.NoError(t, os.MkdirAll(filepath.Dir(message), 0o750))
			require.NoError(t, os.WriteFile(message, []byte("mail"), 0o640))
			if failed {
				tenant.Emails = nil
				exec.Register("systemctl", platform.CmdResult{ExitCode: 1}, nil)
				_, err = p.Provision(ctx, tenant)
				require.Error(t, err)
				exec.Register("systemctl", platform.CmdResult{}, nil)
			}
			reg := provisioner.NewRegistry()
			reg.Register(mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(t.TempDir())))
			orch := orchestrator.New(reg, homes, false, false, false)
			result, err := orch.Reconcile(ctx, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
				Id: "t1", Username: "alice", Status: "active",
			}}})
			require.NoError(t, err)
			require.True(t, result.Success, "%v", result.Results)
			assert.NoFileExists(t, message)
		})
	}
}
