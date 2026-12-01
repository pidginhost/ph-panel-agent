package mail_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

func convergenceTenant(t *testing.T) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  t.TempDir(),
		UID:      1001,
		GID:      1001,
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hashalice", QuotaBytes: 1073741824},
		},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "info@example.com", Destination: "alice@example.com"},
		},
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "testing"},
		},
	}
}

// The reconciler re-applies desired state every tick and reads a
// non-zero Changed as drift it just corrected. This provisioner counted
// one change per mailbox and forwarder on every pass and reloaded
// postfix, dovecot, opendkim and rspamd unconditionally, so a converged
// node bounced its whole mail stack every five minutes forever.
func TestMailProvisionIsQuietOnceConverged(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)
	tenant := convergenceTenant(t)

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, first.Changed, "first pass writes the tenant's mail state")

	before := len(exec.History())
	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Zero(t, second.Changed,
		"a converged node must report no drift; reporting some emits a drift event every tick")
	for _, rec := range exec.History()[before:] {
		assert.NotEqual(t, "systemctl", rec.Command,
			"a no-op pass must not reload the mail stack")
	}
}

// A changed mailbox quota is drift: Dovecot reads the quota from the users
// file, so the file must carry the new limit and the stack must reload.
func TestMailProvisionRewritesAChangedQuota(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)
	tenant := convergenceTenant(t)
	tenant.Emails = append(tenant.Emails, provisioner.EmailInfo{
		Address: "bob@example.com", PasswordHash: "{SHA512-CRYPT}hashbob", QuotaBytes: 1 << 30,
	})

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	for _, step := range []struct {
		name  string
		quota uint64
	}{
		{"increase", 2 << 30},
		{"remove limit", 0},
	} {
		t.Run(step.name, func(t *testing.T) {
			tenant.Emails[0].QuotaBytes = step.quota
			before := len(exec.History())
			result, err := p.Provision(t.Context(), tenant)
			require.NoError(t, err)
			assert.Positive(t, result.Changed, "a new quota is real drift")
			assert.True(t, slices.ContainsFunc(exec.History()[before:], func(rec platform.CmdRecord) bool {
				return rec.Command == "systemctl" && slices.Equal(rec.Args, []string{"reload", "dovecot"})
			}), "Dovecot must reload to apply the new quota")

			users, err := os.ReadFile(filepath.Join(dataDir, "passwd"))
			require.NoError(t, err)
			rows := strings.Split(strings.TrimSuffix(string(users), "\n"), "\n")
			want := map[string]uint64{"alice@example.com": step.quota, "bob@example.com": 1 << 30}
			for _, row := range rows {
				columns := strings.SplitN(row, ":", 8)
				require.Len(t, columns, 8)
				address := columns[0]
				require.Contains(t, want, address)
				quota := want[address]
				delete(want, address)
				var fields []string
				if quota > 0 {
					fields = []string{
						fmt.Sprintf("userdb_quota_rule=*:bytes=%d", quota),
						fmt.Sprintf("userdb_quota_storage_size=%d", quota),
					}
				}
				assert.ElementsMatch(t, fields, strings.Fields(columns[7]), address)
			}
			assert.Empty(t, want, "missing mailboxes")
		})
	}
}

// A real change still has to be reported and still has to reload the
// services that read the file.
func TestMailProvisionReportsARealChange(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)
	tenant := convergenceTenant(t)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Emails = append(tenant.Emails, provisioner.EmailInfo{
		Address: "bob@example.com", PasswordHash: "{SHA512-CRYPT}hashbob", QuotaBytes: 2147483648,
	})

	before := len(exec.History())
	third, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, third.Changed, "a new mailbox is real drift")

	reloaded := false
	for _, rec := range exec.History()[before:] {
		if rec.Command == "systemctl" {
			reloaded = true
		}
	}
	assert.True(t, reloaded, "a real change must still reload the mail stack")

	users, err := os.ReadFile(filepath.Join(dataDir, "tenants", "testtenant", "dovecot-users"))
	require.NoError(t, err)
	assert.Contains(t, string(users), "bob@example.com")
}

// The managed files must not be rewritten on a no-op pass either: the
// live symptom that surfaced this was config mtimes advancing every
// five minutes on a converged node.
func TestMailProvisionLeavesManagedFilesUntouched(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	tenant := convergenceTenant(t)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	managed := filepath.Join(dataDir, "tenants", "testtenant", "dovecot-users")
	first, err := os.Stat(managed)
	require.NoError(t, err)

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	second, err := os.Stat(managed)
	require.NoError(t, err)
	assert.Equal(t, first.ModTime(), second.ModTime(),
		"a no-op pass must not rewrite a managed file")
}

func TestMailProvisionReportsManagedStateWithoutMailboxRows(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(materializingMailExec(t), dataDir)
	tenant := &provisioner.TenantInfo{Username: "emptytenant"}

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, first.Changed,
		"creating managed empty fragments is still a real first-provision change")

	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed)

	removed, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, removed.Changed,
		"removing managed empty fragments is still a real deprovision change")
}

func TestMailProvisionRetriesFailedReload(t *testing.T) {
	tests := []struct {
		name   string
		failed platform.CmdResult
		err    error
	}{
		{name: "non-zero exit", failed: platform.CmdResult{ExitCode: 1, Stderr: "reload failed"}},
		{name: "command error", err: errors.New("systemctl unavailable")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataDir := t.TempDir()
			exec := materializingMailExec(t)
			reloadCalls := 0
			exec.RegisterFunc("systemctl", func(_ []string) (platform.CmdResult, error) {
				reloadCalls++
				if reloadCalls == 1 {
					return tt.failed, tt.err
				}
				return platform.CmdResult{ExitCode: 0}, nil
			})
			p := mail.NewProvisioner(exec, dataDir)

			tenant := convergenceTenant(t)
			_, err := p.Provision(context.Background(), tenant)
			require.Error(t, err)
			assert.Equal(t, 1, reloadCalls)

			second, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Positive(t, second.Changed,
				"successfully retrying a previously failed reload repairs live drift")
			assert.Greater(t, reloadCalls, 1, "an unchanged file must not hide a failed service reload")

			before := reloadCalls
			third, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Zero(t, third.Changed)
			assert.Equal(t, before, reloadCalls, "a successful retry must clear the pending reload")
		})
	}
}

func TestMailProvisionRepairsPostfixDatabasesWithoutLooping(t *testing.T) {
	mapNames := []string{"domains", "mailboxes", "aliases", "uid_map", "gid_map"}
	tests := []struct {
		name         string
		damage       func(*testing.T, string, []string)
		wantPostmaps int
	}{
		{
			name: "missing",
			damage: func(t *testing.T, dataDir string, names []string) {
				for _, name := range names {
					require.NoError(t, os.Remove(filepath.Join(dataDir, name+".db")))
				}
			},
			wantPostmaps: len(mapNames),
		},
		{
			name: "stale",
			damage: func(t *testing.T, dataDir string, _ []string) {
				old := time.Now().Add(-time.Hour)
				require.NoError(t, os.Chtimes(filepath.Join(dataDir, "domains.db"), old, old))
			},
			wantPostmaps: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataDir := t.TempDir()
			exec := materializingMailExec(t)
			p := mail.NewProvisioner(exec, dataDir)
			tenant := convergenceTenant(t)

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			tt.damage(t, dataDir, mapNames)

			before := len(exec.History())
			second, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Zero(t, second.Changed, "compiled-map repair must not be reported as desired-state drift")
			assert.Equal(t, tt.wantPostmaps, commandCount(exec.History()[before:], "postmap"))
			assert.Zero(t, commandCount(exec.History()[before:], "systemctl"),
				"postfix opens hash maps for lookup without a service reload")

			before = len(exec.History())
			third, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Zero(t, third.Changed)
			assert.Zero(t, commandCount(exec.History()[before:], "postmap"),
				"a repaired database must not be compiled again on every reconcile")
		})
	}
}

func materializingMailExec(t *testing.T) *platform.MockExecutor {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("postmap", func(args []string) (platform.CmdResult, error) {
		require.Len(t, args, 1)
		require.NoError(t, os.WriteFile(args[0]+".db", []byte("compiled\n"), 0o644))
		return platform.CmdResult{ExitCode: 0}, nil
	})
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	// Read when a suspension map is built; no recipient delimiter unless a
	// test sets one.
	exec.Register("postconf", postconfSplit(""), nil)
	return exec
}

func commandCount(history []platform.CmdRecord, command string) int {
	count := 0
	for _, record := range history {
		if record.Command == command {
			count++
		}
	}
	return count
}

// postconfSplit answers postconf -h recipient_delimiter owner_request_special
// double_bounce_sender with Postfix's defaults and the given delimiter.
func postconfSplit(delimiter string) platform.CmdResult {
	return platform.CmdResult{Stdout: delimiter + "\nyes\ndouble-bounce\n"}
}
