package mail_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

// suspensionExec answers postmap, systemctl and doveadm, recording each
// mailbox doveadm kicks.
func suspensionExec(t *testing.T, kicked *[]string) *platform.MockExecutor {
	t.Helper()
	exec := materializingMailExec(t)
	exec.RegisterFunc("doveadm", func(args []string) (platform.CmdResult, error) {
		require.Len(t, args, 3)
		require.Equal(t, []string{"kick", "--"}, args[:2], "an address may start with a hyphen")
		*kicked = append(*kicked, args[2])
		return platform.CmdResult{ExitCode: 0}, nil
	})
	return exec
}

func suspensionTenant(homeDir string, emails ...provisioner.EmailInfo) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "testtenant",
		HomeDir:  homeDir,
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: "example.com", MailRouting: provisioner.MailRoutingLocal}},
		Emails:   emails,
	}
}

func TestMailProvisionSuspendsMailboxLogin(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	exec := suspensionExec(t, &kicked)
	p := mail.NewProvisioner(exec, dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "Login@Example.com", PasswordHash: "$2y$10$login", QuotaBytes: 1024, LoginSuspended: true},
		provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"},
	)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	users := readMailFile(t, dataDir, "passwd")
	assert.Contains(t, users,
		"login@example.com:$2y$10$login:1001:1001::"+tenant.HomeDir+"/Maildir/example.com/login::userdb_quota_rule=*:bytes=1024 userdb_quota_storage_size=1024 nologin=y\n",
		"Dovecot refuses IMAP, POP3 and master logins for the row")
	assert.Contains(t, users, "open@example.com:$2y$10$open:1001:1001::"+tenant.HomeDir+"/Maildir/example.com/open::\n")
	assert.Equal(t, "login@example.com\t550 5.7.1 Login to this mailbox is suspended\n",
		readMailFile(t, dataDir, "suspended_logins"),
		"Postfix SASL ignores nologin, so the login is refused for sending as well")
	assert.Empty(t, readMailFile(t, dataDir, "suspended_recipients"), "mail still arrives")
	assert.Contains(t, readMailFile(t, dataDir, "mailboxes"), "login@example.com\t")
	assert.Equal(t, []string{"login@example.com"}, kicked, "open sessions end once the row is published")
	assertKickAfterReload(t, exec.History())

	second, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, second.Changed)
	assert.Len(t, kicked, 1, "a converged pass kicks nobody")

	tenant.Emails[0].LoginSuspended = false
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NotContains(t, readMailFile(t, dataDir, "passwd"), "nologin")
	assert.Empty(t, readMailFile(t, dataDir, "suspended_logins"))
	assert.Len(t, kicked, 1, "restoring a login kicks nobody")
}

func assertKickAfterReload(t *testing.T, history []platform.CmdRecord) {
	t.Helper()
	reloaded := false
	for _, rec := range history {
		if rec.Command == "systemctl" && len(rec.Args) == 2 && rec.Args[1] == "dovecot" {
			reloaded = true
		}
		if rec.Command == "doveadm" {
			assert.True(t, reloaded, "a kick before Dovecot reads the new row lets the client log straight back in")
		}
	}
}

// A kick that fails must be retried even though the next pass finds the
// published files already converged.
func TestMailProvisionRetriesAFailedKick(t *testing.T) {
	dataDir := t.TempDir()
	exec := materializingMailExec(t)
	var calls []string
	exit := 75
	exec.RegisterFunc("doveadm", func(args []string) (platform.CmdResult, error) {
		calls = append(calls, strings.Join(args, " "))
		return platform.CmdResult{ExitCode: exit, Stderr: "anvil unavailable"}, nil
	})
	p := mail.NewProvisioner(exec, dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "login@example.com", PasswordHash: "$2y$10$login", LoginSuspended: true})

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "kick login@example.com")

	// Dovecot 2.3 exits 68 when no session was open.
	exit = 68
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"kick -- login@example.com", "kick -- login@example.com"}, calls)

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Len(t, calls, 2, "a successful kick is not repeated")
}

func TestMailProvisionSuspendsIncomingMail(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "in@example.com", PasswordHash: "$2y$10$in", IncomingSuspended: true},
		provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"},
	)
	tenant.Forwarders = []provisioner.EmailForwarderInfo{
		{Source: "only@example.com", Destination: "In@Example.com"},
		{Source: "both@example.com", Destination: "in@example.com"},
		{Source: "both@example.com", Destination: "open@example.com"},
		{Source: "@example.com", Destination: "in@example.com"},
		{Source: "other@example.com", Destination: "someone@elsewhere.test"},
		{Source: "in@example.com", Destination: "copy@elsewhere.test"},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t,
		"in@example.com\t550 5.2.1 Mailbox is not accepting messages\n"+
			"only@example.com\t550 5.2.1 Mailbox is not accepting messages\n",
		readMailFile(t, dataDir, "suspended_recipients"),
		"the address and a forwarder left without a destination are refused at RCPT")
	assert.Equal(t,
		"both@example.com\topen@example.com\n"+
			"other@example.com\tsomeone@elsewhere.test\n"+
			"in@example.com\tcopy@elsewhere.test\n",
		readMailFile(t, dataDir, "aliases"),
		"forwarders stop delivering into the mailbox and a catch-all left without one is dropped")
	assert.Equal(t, "in@example.com\terror:5.2.1 Mailbox is not accepting messages\n",
		readMailFile(t, dataDir, "suspended_transport"),
		"delivery refuses whatever path reaches the mailbox, local sendmail included")
	assert.Contains(t, readMailFile(t, dataDir, "mailboxes"), "in@example.com\t", "stored mail stays reachable")
	assert.NotContains(t, readMailFile(t, dataDir, "passwd"), "nologin")
	assert.Empty(t, readMailFile(t, dataDir, "suspended_logins"))
	assert.Empty(t, kicked)

	tenant.Emails[0].IncomingSuspended = false
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Empty(t, readMailFile(t, dataDir, "suspended_recipients"))
	assert.Empty(t, readMailFile(t, dataDir, "suspended_transport"))
	aliases := readMailFile(t, dataDir, "aliases")
	assert.Contains(t, aliases, "only@example.com\tIn@Example.com\n", "destinations keep their case, as before")
	assert.Contains(t, aliases, "both@example.com\tin@example.com,open@example.com\n")
	assert.Contains(t, aliases, "@example.com\tin@example.com\n")
}

func TestMailProvisionSuspendsOutgoingMail(t *testing.T) {
	dataDir := t.TempDir()
	homeDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	out := provisioner.EmailInfo{
		Address:              "out@example.com",
		PasswordHash:         "$2y$10$out",
		OutgoingSuspended:    true,
		AutoresponderEnabled: true,
		AutoresponderSubject: "Away",
		AutoresponderBody:    "Back soon.",
		Filters: []provisioner.MailFilterInfo{
			{ID: "1", Name: "boss", Enabled: true, Field: "from", Operator: "contains", Value: "boss", Action: "redirect", Destination: "phone@elsewhere.test"},
			{ID: "2", Name: "news", Enabled: true, Field: "subject", Operator: "contains", Value: "news", Action: "fileinto", Destination: "News"},
		},
	}
	tenant := suspensionTenant(homeDir, out, provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"})
	mailboxHome := filepath.Join(homeDir, "Maildir", "example.com", "out")

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, "out@example.com\t550 5.7.1 Sending from this mailbox is suspended\n",
		readMailFile(t, dataDir, "suspended_logins"))
	assert.Equal(t,
		"@example.com\topen@example.com,out@example.com\n"+
			"out@example.com\tout@example.com\n",
		readMailFile(t, dataDir, "sender_logins"),
		"only the refused login owns the address, so no other login may send as it")
	assert.NotContains(t, readMailFile(t, dataDir, "passwd"), "nologin", "the mailbox still logs in")
	assert.Empty(t, readMailFile(t, dataDir, "suspended_recipients"))
	assert.NoFileExists(t, filepath.Join(mailboxHome, ".phpanel-autoresponder.sieve"), "the autoresponder pauses")
	filters := readMailFile(t, mailboxHome, ".phpanel-filters.sieve")
	assert.Contains(t, filters, `fileinto "News"`)
	assert.NotContains(t, filters, "redirect", "redirect filters pause")
	assert.Empty(t, kicked)

	tenant.Emails[0].OutgoingSuspended = false
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Empty(t, readMailFile(t, dataDir, "suspended_logins"))
	assert.Equal(t, "@example.com\topen@example.com,out@example.com\n", readMailFile(t, dataDir, "sender_logins"))
	assert.FileExists(t, filepath.Join(mailboxHome, ".phpanel-autoresponder.sieve"))
	assert.Contains(t, readMailFile(t, mailboxHome, ".phpanel-filters.sieve"), `redirect "phone@elsewhere.test"`)
}

// A mailbox kept on a domain the tenant no longer owns already has an exact
// sender row; suspending its sending must replace that row's owners, not add
// a second row for the same key.
func TestMailProvisionSuspendsOutgoingMailOfAForeignMailbox(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "kept@old.example", PasswordHash: "$2y$10$kept"},
		provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"},
	)
	tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: "old.example", MailRouting: provisioner.MailRoutingLocal})
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Domains = tenant.Domains[:1]
	tenant.Emails[0].OutgoingSuspended = true
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t,
		"@example.com\tkept@old.example,open@example.com\n"+
			"kept@old.example\tkept@old.example\n",
		readMailFile(t, dataDir, "sender_logins"))
}

func TestMailProvisionSuspendsLoginAndSendingTogether(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	tenant := suspensionTenant(t.TempDir(), provisioner.EmailInfo{
		Address: "both@example.com", PasswordHash: "$2y$10$both",
		LoginSuspended: true, IncomingSuspended: true, OutgoingSuspended: true,
	})

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, "both@example.com\t550 5.7.1 Sending from this mailbox is suspended\n",
		readMailFile(t, dataDir, "suspended_logins"), "one row per login")
	assert.Equal(t, "both@example.com\t550 5.2.1 Mailbox is not accepting messages\n",
		readMailFile(t, dataDir, "suspended_recipients"))
	assert.Contains(t, readMailFile(t, dataDir, "passwd"), "nologin=y")
	assert.Equal(t, []string{"both@example.com"}, kicked)
}

func TestMailProvisionCompilesSuspensionMaps(t *testing.T) {
	dataDir := t.TempDir()
	exec := materializingMailExec(t)
	p := mail.NewProvisioner(exec, dataDir)

	_, err := p.Provision(context.Background(), convergenceTenant(t))
	require.NoError(t, err)
	for _, name := range []string{"suspended_recipients", "suspended_transport", "suspended_logins"} {
		assert.FileExists(t, filepath.Join(dataDir, name+".db"), "Postfix reads %s as a hash map", name)
		assert.FileExists(t, filepath.Join(dataDir, "tenants", "testtenant", name))
	}
}

func TestMailProvisionKicksAHyphenatedMailbox(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "-alice@example.com", PasswordHash: "$2y$10$alice", LoginSuspended: true})

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"-alice@example.com"}, kicked)
}

// A kick owed to a mailbox whose login is restored is not worth retrying:
// restoring the login drops it, so a failing doveadm cannot block the pass.
func TestMailProvisionDropsAKickOnceTheLoginIsRestored(t *testing.T) {
	dataDir := t.TempDir()
	exec := materializingMailExec(t)
	calls := 0
	exec.RegisterFunc("doveadm", func([]string) (platform.CmdResult, error) {
		calls++
		return platform.CmdResult{ExitCode: 75, Stderr: "anvil unavailable"}, nil
	})
	p := mail.NewProvisioner(exec, dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "login@example.com", PasswordHash: "$2y$10$login", LoginSuspended: true})

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)

	tenant.Emails[0].LoginSuspended = false
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

// Forwarding is withdrawn across the node: Postfix checks only the original
// recipient at RCPT, so another tenant's forwarder into an incoming-suspended
// mailbox would still deliver into it.
func TestMailProvisionWithdrawsAnotherTenantsForwarding(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	forwarding := &provisioner.TenantInfo{
		Username: "alpha", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "alpha.example", MailRouting: provisioner.MailRoutingLocal}},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "fwd@alpha.example", Destination: "in@beta.example"},
			{Source: "keep@alpha.example", Destination: "in@beta.example"},
			{Source: "keep@alpha.example", Destination: "elsewhere@remote.test"},
		},
	}
	receiving := &provisioner.TenantInfo{
		Username: "beta", HomeDir: t.TempDir(), UID: 1002, GID: 1002,
		Domains: []provisioner.DomainInfo{{Name: "beta.example", MailRouting: provisioner.MailRoutingLocal}},
		Emails:  []provisioner.EmailInfo{{Address: "in@beta.example", PasswordHash: "$2y$10$in", IncomingSuspended: true}},
	}
	_, err := p.Provision(context.Background(), forwarding)
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), receiving)
	require.NoError(t, err)

	assert.Equal(t, "keep@alpha.example\telsewhere@remote.test\n", readMailFile(t, dataDir, "aliases"))
	assert.Equal(t,
		"in@beta.example\t550 5.2.1 Mailbox is not accepting messages\n"+
			"fwd@alpha.example\t550 5.2.1 Mailbox is not accepting messages\n",
		readMailFile(t, dataDir, "suspended_recipients"))

	receiving.Emails[0].IncomingSuspended = false
	_, err = p.Provision(context.Background(), receiving)
	require.NoError(t, err)
	assert.Equal(t,
		"fwd@alpha.example\tin@beta.example\n"+
			"keep@alpha.example\telsewhere@remote.test,in@beta.example\n",
		readMailFile(t, dataDir, "aliases"), "restoring incoming mail restores the other tenant's forwarding")
	assert.Empty(t, readMailFile(t, dataDir, "suspended_recipients"))
}

// A forwarder into a forwarder that is withdrawn is withdrawn too, and so is
// one into an unknown address a withdrawn catch-all used to take: either
// would otherwise accept mail at RCPT and bounce it after.
func TestMailProvisionWithdrawsChainedForwarding(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "in@example.com", PasswordHash: "$2y$10$in", IncomingSuspended: true},
		provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"},
	)
	tenant.Forwarders = []provisioner.EmailForwarderInfo{
		{Source: "first@example.com", Destination: "second@example.com"},
		{Source: "second@example.com", Destination: "in@example.com"},
		{Source: "@example.com", Destination: "in@example.com"},
		{Source: "ghost@example.com", Destination: "nobody@example.com"},
		{Source: "real@example.com", Destination: "open@example.com"},
		{Source: "outside@example.com", Destination: "someone@remote.test"},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t,
		"real@example.com\topen@example.com\n"+
			"outside@example.com\tsomeone@remote.test\n",
		readMailFile(t, dataDir, "aliases"))
	assert.Equal(t,
		"in@example.com\t550 5.2.1 Mailbox is not accepting messages\n"+
			"second@example.com\t550 5.2.1 Mailbox is not accepting messages\n"+
			"ghost@example.com\t550 5.2.1 Mailbox is not accepting messages\n"+
			"first@example.com\t550 5.2.1 Mailbox is not accepting messages\n",
		readMailFile(t, dataDir, "suspended_recipients"))
}

// With a recipient delimiter Postfix delivers in+tag@ into in@ when in+tag@
// has no row of its own, so forwarding to a tagged address of a suspended
// mailbox is withdrawn too. The delimiter comes from postconf.
func TestMailProvisionWithdrawsForwardingToATaggedAddress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delimiter platform.CmdResult
		err       error
		withdrawn bool
	}{
		{name: "plus", delimiter: postconfSplit("+"), withdrawn: true},
		{name: "several", delimiter: postconfSplit("-+"), withdrawn: true},
		{name: "none", delimiter: postconfSplit(""), withdrawn: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			var kicked []string
			exec := suspensionExec(t, &kicked)
			exec.RegisterFunc("postconf", func(args []string) (platform.CmdResult, error) {
				require.Equal(t, []string{"-h", "recipient_delimiter", "owner_request_special", "double_bounce_sender"}, args)
				return tc.delimiter, tc.err
			})
			p := mail.NewProvisioner(exec, dataDir)
			tenant := suspensionTenant(t.TempDir(),
				provisioner.EmailInfo{Address: "in@example.com", PasswordHash: "$2y$10$in", IncomingSuspended: true},
				provisioner.EmailInfo{Address: "in+own@example.com", PasswordHash: "$2y$10$own"},
			)
			tenant.Forwarders = []provisioner.EmailForwarderInfo{
				{Source: "tagged@example.com", Destination: "in+news@example.com"},
				{Source: "exact@example.com", Destination: "in+own@example.com"},
			}

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			aliases := readMailFile(t, dataDir, "aliases")
			assert.Contains(t, aliases, "exact@example.com\tin+own@example.com\n",
				"an address with its own mailbox is not its base address")
			if tc.withdrawn {
				assert.NotContains(t, aliases, "tagged@")
				assert.Contains(t, readMailFile(t, dataDir, "suspended_recipients"), "tagged@example.com\t")
			} else {
				assert.Contains(t, aliases, "tagged@example.com\tin+news@example.com\n")
			}
		})
	}
}

// A kick left pending by a failed pass is owed only while the login stays
// suspended, even when the rows on disk already match the desired ones.
func TestMailProvisionPrunesPendingKicksEveryPass(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	p := mail.NewProvisioner(suspensionExec(t, &kicked), dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "login@example.com", PasswordHash: "$2y$10$login", LoginSuspended: true},
		provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"},
	)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, []string{"login@example.com"}, kicked)

	pending := filepath.Join(dataDir, "tenants", "testtenant", ".kick-pending")
	require.NoError(t, os.WriteFile(pending, []byte("login@example.com\nopen@example.com\n"), 0o600))
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"login@example.com", "login@example.com"}, kicked,
		"the mailbox whose login was never suspended is not kicked")
	assert.NoFileExists(t, pending)
}

// Maps are not published on a guess about Postfix's address extensions:
// without postconf's answer the pass fails and is retried.
func TestMailProvisionNeedsTheRecipientDelimiter(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	exec := suspensionExec(t, &kicked)
	exec.Register("postconf", platform.CmdResult{ExitCode: 1, Stderr: "postconf: fatal: open /etc/postfix/main.cf"}, nil)
	p := mail.NewProvisioner(exec, dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "in@example.com", PasswordHash: "$2y$10$in", IncomingSuspended: true})
	tenant.Forwarders = []provisioner.EmailForwarderInfo{{Source: "fwd@example.com", Destination: "in@example.com"}}

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "recipient_delimiter")
	assert.NoFileExists(t, filepath.Join(dataDir, "suspended_recipients"), "nothing is published on a guess")

	exec.Register("postconf", postconfSplit("+"), nil)
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Contains(t, readMailFile(t, dataDir, "suspended_recipients"), "fwd@example.com\t")
}

// Postfix's recipient access and sender login lookups fall back from
// in-own@ to in@ when in-own@ has no row. An address with its own mailbox
// or forwarder is not a tagged form of the suspended one, so it gets a row
// that stops that fallback. check_sasl_access matches the login exactly.
func TestMailProvisionKeepsSeparateTaggedAddresses(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	exec := suspensionExec(t, &kicked)
	exec.Register("postconf", postconfSplit("-"), nil)
	p := mail.NewProvisioner(exec, dataDir)
	tenant := suspensionTenant(t.TempDir(),
		provisioner.EmailInfo{Address: "in@example.com", PasswordHash: "$2y$10$in", IncomingSuspended: true},
		provisioner.EmailInfo{Address: "in-own@example.com", PasswordHash: "$2y$10$inown"},
		provisioner.EmailInfo{Address: "out@example.com", PasswordHash: "$2y$10$out", OutgoingSuspended: true, LoginSuspended: true},
		provisioner.EmailInfo{Address: "out-own@example.com", PasswordHash: "$2y$10$outown"},
	)
	tenant.Forwarders = []provisioner.EmailForwarderInfo{
		{Source: "in-list@example.com", Destination: "someone@remote.test"},
		{Source: "out-list@example.com", Destination: "someone@remote.test"},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t,
		"in@example.com\t550 5.2.1 Mailbox is not accepting messages\n"+
			"in-own@example.com\tDUNNO\n"+
			"in-list@example.com\tDUNNO\n",
		readMailFile(t, dataDir, "suspended_recipients"))
	owners := "in-own@example.com,in@example.com,out-own@example.com,out@example.com"
	assert.Equal(t,
		"@example.com\t"+owners+"\n"+
			"out@example.com\tout@example.com\n"+
			"out-own@example.com\t"+owners+"\n"+
			"out-list@example.com\t"+owners+"\n",
		readMailFile(t, dataDir, "sender_logins"))
	assert.Equal(t, "out@example.com\t550 5.7.1 Sending from this mailbox is suspended\n",
		readMailFile(t, dataDir, "suspended_logins"), "no fallback to guard against")
	assert.Equal(t,
		"in@example.com\terror:5.2.1 Mailbox is not accepting messages\n"+
			"in-own@example.com\t:\n",
		readMailFile(t, dataDir, "suspended_transport"),
		"transport lookups fall back too; ':' keeps the separate mailbox's normal delivery")
}

// Postfix never splits postmaster, MAILER-DAEMON or the double-bounce
// sender, and with "-" among the delimiters and owner_request_special on it
// leaves owner-* and *-request whole. Those destinations are not tagged
// forms of a suspended address.
func TestMailProvisionFollowsPostfixSplitExceptions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		postconf  platform.CmdResult
		withdrawn []string
		kept      []string
	}{
		{
			name:      "owner and request addresses are whole",
			postconf:  platform.CmdResult{Stdout: "-\nyes\ndouble-bounce\n"},
			withdrawn: []string{"plain@"},
			kept:      []string{"owner@", "request@", "daemon@", "bounce@"},
		},
		{
			name:      "owner_request_special off",
			postconf:  platform.CmdResult{Stdout: "-\nno\ndouble-bounce\n"},
			withdrawn: []string{"plain@", "owner@", "request@"},
			kept:      []string{"daemon@", "bounce@"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			var kicked []string
			exec := suspensionExec(t, &kicked)
			exec.Register("postconf", tc.postconf, nil)
			p := mail.NewProvisioner(exec, dataDir)
			tenant := suspensionTenant(t.TempDir(),
				provisioner.EmailInfo{Address: "list@example.com", PasswordHash: "$2y$10$list", IncomingSuspended: true},
				provisioner.EmailInfo{Address: "owner@example.com", PasswordHash: "$2y$10$owner", IncomingSuspended: true},
				provisioner.EmailInfo{Address: "mailer@example.com", PasswordHash: "$2y$10$mailer", IncomingSuspended: true},
				provisioner.EmailInfo{Address: "double@example.com", PasswordHash: "$2y$10$double", IncomingSuspended: true},
				provisioner.EmailInfo{Address: "open@example.com", PasswordHash: "$2y$10$open"},
			)
			tenant.Forwarders = []provisioner.EmailForwarderInfo{
				{Source: "plain@example.com", Destination: "list-news@example.com"},
				{Source: "owner@example.com", Destination: "owner-list@example.com"},
				{Source: "request@example.com", Destination: "list-request@example.com"},
				{Source: "daemon@example.com", Destination: "MAILER-DAEMON@example.com"},
				{Source: "bounce@example.com", Destination: "double-bounce@example.com"},
				{Source: "@example.com", Destination: "open@example.com"},
			}
			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			aliases := readMailFile(t, dataDir, "aliases")
			for _, source := range tc.withdrawn {
				assert.NotContains(t, aliases, "\n"+source, "%s forwards into a suspended mailbox", source)
			}
			for _, source := range tc.kept {
				assert.Contains(t, "\n"+aliases, "\n"+source, "%s does not forward into a suspended mailbox", source)
			}
		})
	}
}

// The refusal maps go live before anything else of the pass: a pass that
// fails partway must not publish a suspended mailbox's service first.
func TestMailProvisionPublishesRefusalsFirst(t *testing.T) {
	dataDir := t.TempDir()
	var kicked []string
	exec := suspensionExec(t, &kicked)
	exec.RegisterFunc("postmap", func(args []string) (platform.CmdResult, error) {
		require.Len(t, args, 1)
		if strings.HasSuffix(args[0], "/suspended_logins") {
			return platform.CmdResult{ExitCode: 1, Stderr: "postmap: fatal"}, nil
		}
		require.NoError(t, os.WriteFile(args[0]+".db", []byte("compiled\n"), 0o644))
		return platform.CmdResult{}, nil
	})
	p := mail.NewProvisioner(exec, dataDir)
	tenant := suspensionTenant(t.TempDir(), provisioner.EmailInfo{
		Address: "new@example.com", PasswordHash: "$2y$10$new", LoginSuspended: true, IncomingSuspended: true,
	})

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	var compiled []string
	for _, rec := range exec.History() {
		if rec.Command == "postmap" {
			compiled = append(compiled, filepath.Base(rec.Args[0]))
		}
	}
	assert.Equal(t, []string{"suspended_recipients", "suspended_transport", "suspended_logins"}, compiled,
		"nothing else is compiled before the refusals are live")
	assert.NoFileExists(t, filepath.Join(dataDir, "passwd"), "Dovecot and Postfix SASL do not see the mailbox yet")
	assert.NoFileExists(t, filepath.Join(dataDir, "mailboxes"))
}
