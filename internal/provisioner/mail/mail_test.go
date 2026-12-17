package mail_test

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
)

// newMockExec returns a MockExecutor with postmap and systemctl pre-registered.
func newMockExec() *platform.MockExecutor {
	m := platform.NewMockExecutor()
	m.Register("postmap", platform.CmdResult{ExitCode: 0}, nil)
	m.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	return m
}

func TestMailProvisionerName(t *testing.T) {
	p := mail.NewProvisioner(newMockExec(), t.TempDir())
	assert.Equal(t, "mail", p.Name())
}

func TestMailProvisionCreatesMailboxes(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hashalice", QuotaBytes: 1073741824},
			{Address: "bob@example.com", PasswordHash: "{SHA512-CRYPT}hashbob", QuotaBytes: 2147483648},
		},
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "testing"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")

	// --- per-tenant fragment carries the tenant's contributions ---
	vmapData, err := os.ReadFile(filepath.Join(tenantDir, "virtual_mailbox_maps"))
	require.NoError(t, err)
	assert.Contains(t, string(vmapData), "alice@example.com\ttesttenant/Maildir/example.com/alice/Maildir/")
	assert.Contains(t, string(vmapData), "bob@example.com\ttesttenant/Maildir/example.com/bob/Maildir/")

	dovecotData, err := os.ReadFile(filepath.Join(tenantDir, "dovecot-users"))
	require.NoError(t, err)
	assert.Contains(t, string(dovecotData), "alice@example.com:{SHA512-CRYPT}hashalice:1001:1001::/home/testtenant/Maildir/example.com/alice::userdb_quota_rule=*:bytes=1073741824")
	assert.Contains(t, string(dovecotData), "bob@example.com:{SHA512-CRYPT}hashbob:1001:1001::/home/testtenant/Maildir/example.com/bob::userdb_quota_rule=*:bytes=2147483648")

	// --- aggregate maps reflect the tenant's emails ---
	aggMailboxes, err := os.ReadFile(filepath.Join(dataDir, "mailboxes"))
	require.NoError(t, err)
	assert.Contains(t, string(aggMailboxes), "alice@example.com")
	assert.Contains(t, string(aggMailboxes), "bob@example.com")

	aggDomains, err := os.ReadFile(filepath.Join(dataDir, "domains"))
	require.NoError(t, err)
	assert.Contains(t, string(aggDomains), "example.com\tOK")

	aggPasswd, err := os.ReadFile(filepath.Join(dataDir, "passwd"))
	require.NoError(t, err)
	assert.Contains(t, string(aggPasswd), "alice@example.com")

	aggMTASTS, err := os.ReadFile(filepath.Join(dataDir, "mta-sts"))
	require.NoError(t, err)
	assert.Contains(t, string(aggMTASTS), "example.com\ttesting\n")

	// --- postmap is invoked on each aggregate map (11): the suspension
	// maps first, so a refusal is live before the service it guards, then
	// domains, mailboxes, aliases, uid_map, gid_map, sender_logins,
	// login_senders and sender_transport. Then we reload postfix + dovecot
	// + rspamd, the DKIM signer (3 more). The order matters: maps are
	// rebuilt before services are told to re-read them.
	history := exec.History()
	require.Len(t, history, 14)
	for i, name := range []string{"suspended_recipients", "suspended_transport", "suspended_logins", "domains", "mailboxes", "aliases", "uid_map", "gid_map", "sender_logins", "login_senders", "sender_transport"} {
		assert.Equal(t, "postmap", history[i].Command)
		assert.True(t, strings.HasSuffix(history[i].Args[0], "/"+name), "postmap %d should hash %s, got %v", i, name, history[i].Args)
	}
	assert.Equal(t, "systemctl", history[11].Command)
	assert.Equal(t, []string{"reload", "postfix"}, history[11].Args)
	assert.Equal(t, "systemctl", history[12].Command)
	assert.Equal(t, []string{"reload", "dovecot"}, history[12].Args)
	assert.Equal(t, "systemctl", history[13].Command)
	assert.Equal(t, []string{"reload", "rspamd"}, history[13].Args)
}

func TestMailProvisionAggregatesOwnerMapsInTenantOrder(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	// Each tenant owns its own domain: one domain's senders cannot belong
	// to two tenants.
	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "zeta",
		HomeDir:  "/home/zeta",
		UID:      2002,
		GID:      3002,
		Domains:  []provisioner.DomainInfo{{Name: "example.net"}},
		Emails: []provisioner.EmailInfo{
			{Address: "zeta@example.net", PasswordHash: "{SHA512-CRYPT}hashzeta"},
		},
	})
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alpha",
		HomeDir:  "/home/alpha",
		UID:      1001,
		GID:      3001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "alpha@example.com", PasswordHash: "{SHA512-CRYPT}hashalpha"},
		},
	})
	require.NoError(t, err)

	uidMap, err := os.ReadFile(filepath.Join(dataDir, "uid_map"))
	require.NoError(t, err)
	assert.Equal(t, "alpha@example.com\t1001\nzeta@example.net\t2002\n", string(uidMap))

	gidMap, err := os.ReadFile(filepath.Join(dataDir, "gid_map"))
	require.NoError(t, err)
	assert.Equal(t, "alpha@example.com\t3001\nzeta@example.net\t3002\n", string(gidMap))
}

func TestMailProvisionRejectsDuplicateMailboxAcrossTenantOwnerMaps(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "beta",
		HomeDir:  "/home/beta",
		UID:      2002,
		GID:      3002,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "shared@example.com", PasswordHash: "{SHA512-CRYPT}hashbeta"},
		},
	})
	require.NoError(t, err)

	_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alpha",
		HomeDir:  "/home/alpha",
		UID:      1001,
		GID:      3001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: " Shared@Example.com ", PasswordHash: "{SHA512-CRYPT}hashalpha"},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate virtual_mailbox_maps key")
	assert.Contains(t, err.Error(), "shared@example.com")
	assert.Contains(t, err.Error(), "alpha")
	assert.Contains(t, err.Error(), "beta")
	assert.NoFileExists(t, filepath.Join(dataDir, "tenants", "alpha", "virtual_uid_map"),
		"ownership conflicts are rejected before candidate maps are written")
}

func TestMailProvisionCanonicalizesMailboxAddressAcrossFragments(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: " Alice@Example.COM ", PasswordHash: "{SHA512-CRYPT}hashalice"},
		},
	})
	require.NoError(t, err)

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")
	vmapData, err := os.ReadFile(filepath.Join(tenantDir, "virtual_mailbox_maps"))
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com\ttesttenant/Maildir/example.com/alice/Maildir/\n", string(vmapData))
	domainsData, err := os.ReadFile(filepath.Join(tenantDir, "domains"))
	require.NoError(t, err)
	assert.Equal(t, "example.com\tOK\n", string(domainsData))
	dovecotData, err := os.ReadFile(filepath.Join(tenantDir, "dovecot-users"))
	require.NoError(t, err)
	assert.Contains(t, string(dovecotData), "alice@example.com:{SHA512-CRYPT}hashalice:1001:1001::/home/testtenant/Maildir/example.com/alice::")
}

func TestMailProvisionWritesAutoresponderSieve(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	vmailHome := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{
				Address:              "Alice@Example.com",
				PasswordHash:         "$2y$10$hash",
				AutoresponderEnabled: true,
				AutoresponderSubject: `Out "today"`,
				AutoresponderBody:    "I am away.\n.Replies are delayed.",
			},
		},
	})
	require.NoError(t, err)

	body, err := os.ReadFile(filepath.Join(homeDir, "Maildir", "example.com", "alice", ".phpanel-autoresponder.sieve"))
	require.NoError(t, err)
	text := string(body)
	assert.Contains(t, text, `require ["vacation"];`)
	assert.Contains(t, text, `:subject "Out \"today\""`)
	assert.Contains(t, text, "I am away.\n..Replies are delayed.\n.\n;")
	require.NoFileExists(t, filepath.Join(vmailHome, "example.com", "alice", ".phpanel-autoresponder.sieve"))
}

func TestMailProvisionWritesMailboxFiltersSieve(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	vmailHome := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{
				Address:      "Alice@Example.com",
				PasswordHash: "$2y$10$hash",
				Filters: []provisioner.MailFilterInfo{
					{
						ID:          "rule-1",
						Name:        "Invoices",
						Enabled:     true,
						Field:       "subject",
						Operator:    "contains",
						Value:       `Invoice "paid"`,
						Action:      "fileinto",
						Destination: "Invoices",
					},
					{
						ID:       "rule-2",
						Name:     "Spam discard",
						Enabled:  true,
						Field:    "body",
						Operator: "contains",
						Value:    "buy now",
						Action:   "discard",
					},
				},
			},
		},
	})
	require.NoError(t, err)

	body, err := os.ReadFile(filepath.Join(homeDir, "Maildir", "example.com", "alice", ".phpanel-filters.sieve"))
	require.NoError(t, err)
	text := string(body)
	assert.Contains(t, text, `require ["body", "fileinto"];`)
	assert.Contains(t, text, `if header :contains "Subject" "Invoice \"paid\""`)
	assert.Contains(t, text, `fileinto "Invoices";`)
	assert.Contains(t, text, `if body :contains "buy now"`)
	assert.Contains(t, text, "discard;\n  stop;")
	require.NoFileExists(t, filepath.Join(vmailHome, "example.com", "alice", ".phpanel-filters.sieve"))
}

func TestMailProvisionRemovesMailboxFiltersSieveWhenNoEnabledFilters(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	vmailHome := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))
	home := filepath.Join(homeDir, "Maildir", "example.com", "alice")
	require.NoError(t, os.MkdirAll(home, 0o750))
	scriptPath := filepath.Join(home, ".phpanel-filters.sieve")
	require.NoError(t, os.WriteFile(scriptPath, []byte("old"), 0o640))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{
				Address:      "alice@example.com",
				PasswordHash: "$2y$10$hash",
				Filters: []provisioner.MailFilterInfo{
					{ID: "disabled", Enabled: false, Field: "subject", Operator: "contains", Value: "x", Action: "discard"},
				},
			},
		},
	})
	require.NoError(t, err)

	_, err = os.Stat(scriptPath)
	assert.True(t, os.IsNotExist(err))
}

func TestMailProvisionRejectsInvalidMailboxFilter(t *testing.T) {
	dataDir := t.TempDir()
	vmailHome := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{
				Address:      "alice@example.com",
				PasswordHash: "$2y$10$hash",
				Filters: []provisioner.MailFilterInfo{
					{ID: "bad", Enabled: true, Field: "subject", Operator: "contains", Value: "x", Action: "redirect"},
				},
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "redirect destination is invalid")
}

func TestMailProvisionRejectsInvalidAutoresponder(t *testing.T) {
	dataDir := t.TempDir()
	vmailHome := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{
				Address:              "alice@example.com",
				PasswordHash:         "$2y$10$hash",
				AutoresponderEnabled: true,
				AutoresponderSubject: "Out",
			},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "body is required")
}

func TestMailProvisionRejectsMalformedMailboxWithoutLeavingPostfixMap(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  t.TempDir(),
		UID:      1001,
		GID:      1001,
		Emails: []provisioner.EmailInfo{
			{Address: "alice@ops@example.com", PasswordHash: "$2y$10$hash"},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid address")
	require.NoFileExists(t, filepath.Join(dataDir, "tenants", "alice", "virtual_mailbox_maps"))
	require.NoFileExists(t, filepath.Join(dataDir, "tenants", "alice", "dovecot-users"))
}

func TestMailDeprovisionRemovesAutoresponderSieve(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	vmailHome := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{
				Address:              "alice@example.com",
				PasswordHash:         "$2y$10$hash",
				AutoresponderEnabled: true,
				AutoresponderSubject: "Out",
				AutoresponderBody:    "Back tomorrow.",
			},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	scriptPath := filepath.Join(homeDir, "Maildir", "example.com", "alice", ".phpanel-autoresponder.sieve")
	require.FileExists(t, scriptPath)

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	require.NoFileExists(t, scriptPath)
}

func TestMailProvisionWritesRspamdTenantOutboundRateLimit(t *testing.T) {
	dataDir := t.TempDir()
	ratelimitPath := filepath.Join(t.TempDir(), "ratelimit.conf")
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithRatelimitConfig(ratelimitPath, 100, 200))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		ID:       "tenant-1",
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Limits:   provisioner.ResourceLimits{OutboundMailPerHour: 75},
		Emails: []provisioner.EmailInfo{
			{Address: "Alice@Example.com", PasswordHash: "$2y$10$hash"},
		},
	})
	require.NoError(t, err)

	body, err := os.ReadFile(ratelimitPath)
	require.NoError(t, err)
	text := string(body)
	assert.Contains(t, text, `authenticated_user = {`)
	assert.Contains(t, text, `rate = "100 / 1h";`)
	assert.Contains(t, text, `phpanel_alice_outbound = {`)
	assert.Contains(t, text, `selector = "user.lower.in('alice@example.com')";`)
	assert.Contains(t, text, `rate = "75 / 1h";`)
}

func TestMailProvisionWritesRspamdTenantSpamSettings(t *testing.T) {
	dataDir := t.TempDir()
	settingsPath := filepath.Join(t.TempDir(), "settings.conf")
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithSpamSettingsConfig(settingsPath))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		ID:       "tenant-1",
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
		SpamPolicy: provisioner.MailSpamPolicy{
			Mode:          provisioner.MailSpamModeStrict,
			SubjectPrefix: "JUNK",
		},
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "Alice@Example.com", PasswordHash: "$2y$10$hash"},
		},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "Sales@Example.com", Destination: "alice@example.com"},
		},
	})
	require.NoError(t, err)

	body, err := os.ReadFile(settingsPath)
	require.NoError(t, err)
	text := string(body)
	assert.Contains(t, text, `phpanel_alice_spam_policy = {`)
	assert.Contains(t, text, `rcpt = ["alice@example.com","sales@example.com"];`)
	assert.Contains(t, text, `"add header" = 4.0;`)
	assert.Contains(t, text, `"rewrite subject" = 6.0;`)
	assert.Contains(t, text, `reject = 10.0;`)
	assert.Contains(t, text, `subject = "JUNK %s";`)
}

// The settings file is shared by every tenant on the node. libucl refuses
// a control byte inside a quoted string, so one tenant's value would stop
// rspamd, and DKIM signing with it, at the next restart. "$" starts a UCL
// variable reference and has no escape that works in every string.
func TestMailProvisionRendersRspamdSettingsSafeForUCL(t *testing.T) {
	cases := []struct {
		name, prefix, subject string
	}{
		{"control and variable syntax", "JUNK\t$CONFDIR\x01 ${HOSTNAME}\x7f", `subject = "JUNK CONFDIR {HOSTNAME} %s";`},
		{"nothing left falls back", "$\x01\x1f", `subject = "[SPAM] %s";`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settingsPath := filepath.Join(t.TempDir(), "settings.conf")
			p := mail.NewProvisioner(newMockExec(), t.TempDir(), mail.WithSpamSettingsConfig(settingsPath))
			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				ID: "tenant-1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001,
				SpamPolicy: provisioner.MailSpamPolicy{
					Mode:          provisioner.MailSpamModeStrict,
					SubjectPrefix: tc.prefix,
					Allowlist:     []string{"newsletter@example.org"},
				},
				Domains: []provisioner.DomainInfo{{Name: "example.com"}},
				Emails:  []provisioner.EmailInfo{{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hash"}},
			})
			require.NoError(t, err)

			body, err := os.ReadFile(settingsPath)
			require.NoError(t, err)
			text := string(body)
			assert.Contains(t, text, tc.subject)
			assert.Contains(t, text, `from = ["newsletter@example.org"];`)
			assert.NotContains(t, text, "$")
			for _, r := range text {
				if r != '\n' {
					assert.False(t, unicode.IsControl(r), "control character %U in rendered settings", r)
				}
			}
		})
	}
}

func TestMailDeprovisionRemovesMailboxes(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hashalice", QuotaBytes: 1073741824},
		},
	}

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.DirExists(t, tenantDir)

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	// The per-tenant subdir is wiped on Deprovision so a stray
	// fragment can't leak back into the aggregate on a later run.
	require.NoDirExists(t, tenantDir)

	// Aggregates are rewritten empty (no remaining tenants).
	aggMailboxes, err := os.ReadFile(filepath.Join(dataDir, "mailboxes"))
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(aggMailboxes)))

	aggPasswd, err := os.ReadFile(filepath.Join(dataDir, "passwd"))
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(aggPasswd)))
}

func TestMailDeprovisionRemovesTenantDovecotStorage(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)
	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  homeDir,
		UID:      1001,
		GID:      1001,
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hashalice"},
		},
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
	}
	maildir := filepath.Join(homeDir, "Maildir", "example.com", "alice", "Maildir", "cur")
	require.NoError(t, os.MkdirAll(maildir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(maildir, "message.eml"), []byte("body"), 0o640))

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)

	require.NoDirExists(t, filepath.Join(homeDir, "Maildir", "example.com"))
}

func TestMailProvisionHandlesRemovedEmails(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "current@example.com", PasswordHash: "{SHA512-CRYPT}hashcurrent", QuotaBytes: 500000000},
		},
		RemovedEmails: []provisioner.EmailInfo{
			{Address: "removed@example.com", PasswordHash: "{SHA512-CRYPT}hashremoved", QuotaBytes: 500000000},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")

	vmapData, err := os.ReadFile(filepath.Join(tenantDir, "virtual_mailbox_maps"))
	require.NoError(t, err)
	assert.Contains(t, string(vmapData), "current@example.com")
	assert.NotContains(t, string(vmapData), "removed@example.com")

	dovecotData, err := os.ReadFile(filepath.Join(tenantDir, "dovecot-users"))
	require.NoError(t, err)
	assert.Contains(t, string(dovecotData), "current@example.com")
	assert.NotContains(t, string(dovecotData), "removed@example.com")
}

// A mailbox deleted while its tenant stays used to keep its Maildir, so a
// mailbox created again under the same address got the old mail back.
func TestMailProvisionRemovesStorageOfRemovedMailbox(t *testing.T) {
	ctx := context.Background()
	dataDir, homeDir, vmailHome := t.TempDir(), t.TempDir(), t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(vmailHome))
	alice := provisioner.EmailInfo{
		Address: "Alice@Example.com", PasswordHash: "$2y$10$hash",
		AutoresponderEnabled: true, AutoresponderSubject: "Away", AutoresponderBody: "Back soon.",
	}
	bob := provisioner.EmailInfo{Address: "bob@example.com", PasswordHash: "$2y$10$hash"}
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: homeDir, UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
		Emails:  []provisioner.EmailInfo{alice, bob},
	}
	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	for _, local := range []string{"alice", "bob"} {
		maildir := filepath.Join(homeDir, "Maildir", "example.com", local, "Maildir")
		require.NoError(t, os.MkdirAll(filepath.Join(maildir, "cur"), 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(maildir, "cur", "message.eml"), []byte("old mail"), 0o640))
		require.NoError(t, os.WriteFile(filepath.Join(maildir, "maildirsize"), []byte("1024S\n"), 0o640))
		require.NoError(t, os.WriteFile(filepath.Join(maildir, "dovecot.index"), []byte("index"), 0o640))
		legacy := filepath.Join(vmailHome, "example.com", local, "cur")
		require.NoError(t, os.MkdirAll(legacy, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(legacy, "message.eml"), []byte("legacy mail"), 0o640))
	}

	tenant.Emails = []provisioner.EmailInfo{bob}
	tenant.RemovedEmails = []provisioner.EmailInfo{{Address: alice.Address}}
	result, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Positive(t, result.Changed)
	assert.NoDirExists(t, filepath.Join(homeDir, "Maildir", "example.com", "alice"),
		"the Maildir, its index and quota files and the Sieve scripts go with the mailbox")
	assert.NoDirExists(t, filepath.Join(vmailHome, "example.com", "alice"),
		"a legacy tree would be migrated back into a recreated mailbox")
	assert.FileExists(t, filepath.Join(homeDir, "Maildir", "example.com", "bob", "Maildir", "cur", "message.eml"))
	assert.FileExists(t, filepath.Join(vmailHome, "example.com", "bob", "cur", "message.eml"))
	passwd, err := os.ReadFile(filepath.Join(dataDir, "passwd"))
	require.NoError(t, err)
	assert.NotContains(t, string(passwd), "alice@example.com")

	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err, "retrying the same change must converge")

	tenant.Emails = []provisioner.EmailInfo{bob, {Address: "alice@example.com", PasswordHash: "$2y$10$hash"}}
	tenant.RemovedEmails = nil
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(homeDir, "Maildir", "example.com", "alice", "Maildir"),
		"a recreated mailbox starts empty")
}

// Mail stays reachable while a tenant is suspended, and an Email DELETE then
// reaches mail as a suspend pass. Resume does not see the removal again, so
// the suspend pass has to drop the mailbox and its storage.
func TestMailSuspendAppliesMailboxRemoval(t *testing.T) {
	ctx := context.Background()
	dataDir, homeDir := t.TempDir(), t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	alice := provisioner.EmailInfo{Address: "alice@example.com", PasswordHash: "$2y$10$hash"}
	bob := provisioner.EmailInfo{Address: "bob@example.com", PasswordHash: "$2y$10$hash"}
	tenant := &provisioner.TenantInfo{
		Username: "alice", Status: "suspended", HomeDir: homeDir, UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
		Emails:  []provisioner.EmailInfo{alice, bob},
	}
	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	message := func(local string) string {
		path := filepath.Join(homeDir, "Maildir", "example.com", local, "Maildir", "cur", "message.eml")
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte("mail"), 0o640))
		return path
	}
	message("alice")
	bobMessage := message("bob")

	tenant.Emails, tenant.RemovedEmails = []provisioner.EmailInfo{bob}, []provisioner.EmailInfo{{Address: alice.Address}}
	result, err := p.Suspend(ctx, tenant)
	require.NoError(t, err)
	assert.Positive(t, result.Changed)
	assert.NoDirExists(t, filepath.Join(homeDir, "Maildir", "example.com", "alice"))
	passwd, err := os.ReadFile(filepath.Join(dataDir, "passwd"))
	require.NoError(t, err)
	assert.NotContains(t, string(passwd), "alice@example.com")
	assert.Contains(t, string(passwd), "bob@example.com")

	// Without an account the system stage verified in this chain, mail is
	// left alone, and a removal is reported rather than silently dropped.
	unverified := *tenant
	unverified.UID, unverified.GID = 0, 0
	unverified.Emails, unverified.RemovedEmails = nil, []provisioner.EmailInfo{{Address: bob.Address}}
	_, err = p.Suspend(ctx, &unverified)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not verified")
	assert.FileExists(t, bobMessage)

	unverified.RemovedEmails = nil
	_, err = p.Suspend(ctx, &unverified)
	require.Error(t, err, "a saved deletion must remain an error until the account is verified")
	assert.FileExists(t, bobMessage)
	unverified.Emails = tenant.Emails
	result, err = p.Suspend(ctx, &unverified)
	require.NoError(t, err)
	assert.Zero(t, result.Changed)
	passwd, err = os.ReadFile(filepath.Join(dataDir, "passwd"))
	require.NoError(t, err)
	assert.Contains(t, string(passwd), "bob@example.com")
}

// RemovedEmails compares raw addresses, so a change of letter case shows up
// as a removal of the mailbox that is still in desired state.
func TestMailProvisionKeepsStorageOfMailboxStillInDesiredState(t *testing.T) {
	dataDir, homeDir := t.TempDir(), t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	message := filepath.Join(homeDir, "Maildir", "example.com", "alice", "Maildir", "cur", "message.eml")
	require.NoError(t, os.MkdirAll(filepath.Dir(message), 0o750))
	require.NoError(t, os.WriteFile(message, []byte("mail"), 0o640))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "alice", HomeDir: homeDir, UID: 1001, GID: 1001,
		Domains:       []provisioner.DomainInfo{{Name: "example.com"}},
		Emails:        []provisioner.EmailInfo{{Address: " Alice@Example.COM ", PasswordHash: "$2y$10$hash"}},
		RemovedEmails: []provisioner.EmailInfo{{Address: "alice@example.com"}},
	})
	require.NoError(t, err)
	assert.FileExists(t, message)
}

func TestMailProvisionReloadFailure(t *testing.T) {
	dataDir := t.TempDir()
	exec := platform.NewMockExecutor()
	exec.Register("postmap", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 1, Stderr: "unit not found"}, nil)
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hash", QuotaBytes: 0},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	// First reloaded service is postfix.
	assert.Contains(t, err.Error(), "reload postfix")
}

func TestDovecotPasswdNoQuotaWhenZero(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "noquota@example.com", PasswordHash: "{SHA512-CRYPT}hashval", QuotaBytes: 0},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")
	dovecotData, err := os.ReadFile(filepath.Join(tenantDir, "dovecot-users"))
	require.NoError(t, err)
	dovecotStr := string(dovecotData)

	assert.Contains(t, dovecotStr, "noquota@example.com:{SHA512-CRYPT}hashval")
	assert.NotContains(t, dovecotStr, "userdb_quota_rule")
}

func TestMailProvisionWritesForwarders(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}, {Name: "example.net"}},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "sales@example.com", Destination: "alice@elsewhere.com"},
			{Source: "support@example.com", Destination: "alice@elsewhere.com"},
			{Source: "@example.net", Destination: "catchall@elsewhere.com"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 3, result.Changed, "Changed counts emails + forwarders")

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")
	aliasData, err := os.ReadFile(filepath.Join(tenantDir, "virtual_alias_maps"))
	require.NoError(t, err)
	aliasStr := string(aliasData)

	assert.Contains(t, aliasStr, "sales@example.com\talice@elsewhere.com")
	assert.Contains(t, aliasStr, "support@example.com\talice@elsewhere.com")
	assert.Contains(t, aliasStr, "@example.net\tcatchall@elsewhere.com")

	// Aggregate aliases reflects forwarders too.
	aggAliases, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
	require.NoError(t, err)
	assert.Contains(t, string(aggAliases), "sales@example.com")

	domains, err := os.ReadFile(filepath.Join(dataDir, "domains"))
	require.NoError(t, err)
	assert.Contains(t, string(domains), "example.net\tOK")
}

func TestMailProvisionSkipsRemoteRoutedDomains(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", MailRouting: provisioner.MailRoutingRemote},
			{Name: "local.example", MailRouting: provisioner.MailRoutingLocal},
		},
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hashalice"},
			{Address: "bob@local.example", PasswordHash: "{SHA512-CRYPT}hashbob"},
		},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "sales@example.com", Destination: "alice@elsewhere.com"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	domains, err := os.ReadFile(filepath.Join(dataDir, "domains"))
	require.NoError(t, err)
	assert.NotContains(t, string(domains), "example.com\tOK")
	assert.Contains(t, string(domains), "local.example\tOK")
}

func TestMailProvisionRejectsMalformedForwarder(t *testing.T) {
	cases := []struct {
		name      string
		forwarder provisioner.EmailForwarderInfo
		wantErr   string
	}{
		{
			name:      "empty source",
			forwarder: provisioner.EmailForwarderInfo{Source: "", Destination: "alice@elsewhere.com"},
			wantErr:   "empty source or destination",
		},
		{
			name:      "empty destination",
			forwarder: provisioner.EmailForwarderInfo{Source: "sales@example.com", Destination: ""},
			wantErr:   "empty source or destination",
		},
		{
			name:      "source without @",
			forwarder: provisioner.EmailForwarderInfo{Source: "sales", Destination: "alice@elsewhere.com"},
			wantErr:   "must be fully qualified",
		},
		{
			name:      "destination without @",
			forwarder: provisioner.EmailForwarderInfo{Source: "sales@example.com", Destination: "alice"},
			wantErr:   "must be fully qualified",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			exec := newMockExec()
			p := mail.NewProvisioner(exec, dataDir)
			tenant := &provisioner.TenantInfo{
				Username:   "testtenant",
				HomeDir:    "/home/testtenant",
				UID:        1001,
				GID:        1001,
				Forwarders: []provisioner.EmailForwarderInfo{tc.forwarder},
			}
			_, err := p.Provision(context.Background(), tenant)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestMailProvisionBothEmailsAndForwarders(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	tenant := &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  "/home/testtenant",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "{SHA512-CRYPT}hash", QuotaBytes: 1024},
		},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "sales@example.com", Destination: "alice@example.com"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	tenantDir := filepath.Join(dataDir, "tenants", "testtenant")
	vmap, _ := os.ReadFile(filepath.Join(tenantDir, "virtual_mailbox_maps"))
	aliases, _ := os.ReadFile(filepath.Join(tenantDir, "virtual_alias_maps"))

	assert.Contains(t, string(vmap), "alice@example.com")
	assert.Contains(t, string(aliases), "sales@example.com\talice@example.com")
}

// TestMailProvisionWritesSpamAllowBlockAndScore pins the per-tenant
// rspamd rendering of the allowlist (trusted senders bypass spam
// actions), the blocklist (rejected outright), and a custom score
// override for the flag-as-spam action.
func TestMailProvisionWritesSpamAllowBlockAndScore(t *testing.T) {
	dataDir := t.TempDir()
	settingsPath := filepath.Join(t.TempDir(), "settings.conf")
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithSpamSettingsConfig(settingsPath))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		ID:       "tenant-1",
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
		SpamPolicy: provisioner.MailSpamPolicy{
			Mode:           provisioner.MailSpamModeStandard,
			Allowlist:      []string{"Trusted@Partner.com", "Newsletter.example"},
			Blocklist:      []string{"spammer@bad.example"},
			ScoreThreshold: 8.55,
		},
		Emails: []provisioner.EmailInfo{
			{Address: "alice@example.com", PasswordHash: "$2y$10$hash"},
		},
	})
	require.NoError(t, err)

	body, err := os.ReadFile(settingsPath)
	require.NoError(t, err)
	text := string(body)

	// Score override shifts every action by the same delta so the action
	// ordering remains valid around the requested add-header threshold.
	assert.Contains(t, text, `greylist = 6.55;`)
	assert.Contains(t, text, `"add header" = 8.55;`)
	assert.Contains(t, text, `"rewrite subject" = 12.55;`)
	assert.Contains(t, text, `reject = 17.55;`)
	// Allowlist block: trusted senders, lowercased, high priority.
	assert.Contains(t, text, `phpanel_alice_allowlist = {`)
	assert.Contains(t, text, `"trusted@partner.com"`)
	assert.Contains(t, text, `"@newsletter.example"`)
	assert.Contains(t, text, `reject = null;`)
	assert.Contains(t, text, `"rewrite subject" = null;`)
	assert.Contains(t, text, `"add header" = null;`)
	assert.Contains(t, text, `greylist = null;`)
	assert.NotContains(t, text, `9999.0`)
	// The main, allow, and block rules must all be recipient-scoped.
	assert.Equal(t, 3, strings.Count(text, `rcpt = ["alice@example.com"];`))
	// Blocklist has higher priority than allowlist and injects a symbol
	// that makes rejection independent of the message's original score.
	assert.Contains(t, text, `phpanel_alice_blocklist = {`)
	assert.Contains(t, text, `priority = 4;`)
	assert.Contains(t, text, `"spammer@bad.example"`)
	assert.Contains(t, text, `PHPANEL_ALICE_BLOCKLIST = 1000000.0;`)
	assert.Contains(t, text, `symbols = ["PHPANEL_ALICE_BLOCKLIST"];`)
	assert.Contains(t, text, `reject = 0.0;`)
}

func TestMailProvisionRejectsInvalidSpamControls(t *testing.T) {
	tooMany := make([]string, 257)
	for i := range tooMany {
		tooMany[i] = "sender@example.com"
	}

	tests := []struct {
		name    string
		policy  provisioner.MailSpamPolicy
		wantErr string
	}{
		{
			name:    "negative score",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, ScoreThreshold: -1},
			wantErr: "score threshold must be between 0 and 1000",
		},
		{
			name:    "nan score",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, ScoreThreshold: math.NaN()},
			wantErr: "score threshold must be finite",
		},
		{
			name:    "infinite score",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, ScoreThreshold: math.Inf(1)},
			wantErr: "score threshold must be finite",
		},
		{
			name:    "oversized score",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, ScoreThreshold: 1000.1},
			wantErr: "score threshold must be between 0 and 1000",
		},
		{
			name:    "dropping a dollar would allow a different sender",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, Allowlist: []string{"news$letter@example.org"}},
			wantErr: "allowlist entry 1",
		},
		{
			name:    "dropping a dollar would block an entire domain",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, Blocklist: []string{"$@example.org"}},
			wantErr: "blocklist entry 1",
		},
		{
			name:    "malformed address",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, Allowlist: []string{"bad;local@example.com"}},
			wantErr: "allowlist entry 1",
		},
		{
			name:    "malformed domain",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, Blocklist: []string{"bad_domain.example"}},
			wantErr: "blocklist entry 1",
		},
		{
			name:    "too many entries",
			policy:  provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard, Allowlist: tooMany},
			wantErr: "allowlist has 257 entries; maximum is 256",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataDir := t.TempDir()
			settingsPath := filepath.Join(t.TempDir(), "settings.conf")
			p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithSpamSettingsConfig(settingsPath))

			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				ID:         "tenant-1",
				Username:   "alice",
				HomeDir:    "/home/alice",
				UID:        1001,
				GID:        1001,
				SpamPolicy: tt.policy,
				Domains:    []provisioner.DomainInfo{{Name: "example.com"}},
				Emails: []provisioner.EmailInfo{
					{Address: "alice@example.com", PasswordHash: "$2y$10$hash"},
				},
			})

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.NoFileExists(t, settingsPath)
			_, statErr := os.Stat(filepath.Join(dataDir, "tenants", "alice", "virtual_mailbox_maps"))
			assert.ErrorIs(t, statErr, os.ErrNotExist, "validation must run before fragment writes")
		})
	}
}

// TestMailProvisionSpamNoListsOmitsBlocks pins that a tenant without
// allow/block lists gets no allowlist/blocklist blocks (only the main
// policy), so the config stays minimal.
func TestMailProvisionSpamNoListsOmitsBlocks(t *testing.T) {
	dataDir := t.TempDir()
	settingsPath := filepath.Join(t.TempDir(), "settings.conf")
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir, mail.WithSpamSettingsConfig(settingsPath))

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		ID: "tenant-1", Username: "bob", HomeDir: "/home/bob", UID: 1001, GID: 1001,
		Domains:    []provisioner.DomainInfo{{Name: "example.com"}},
		SpamPolicy: provisioner.MailSpamPolicy{Mode: provisioner.MailSpamModeStandard},
		Emails:     []provisioner.EmailInfo{{Address: "bob@example.com", PasswordHash: "$2y$10$hash"}},
	})
	require.NoError(t, err)

	body, err := os.ReadFile(settingsPath)
	require.NoError(t, err)
	text := string(body)
	assert.NotContains(t, text, "allowlist")
	assert.NotContains(t, text, "blocklist")
}
