package mail_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
)

// A domain whose ownership the panel has not verified keeps its mailboxes,
// but the node neither accepts mail for it, redirects it through
// forwarders, lets logins send as it nor signs for it. Verifying it turns
// all of that on with the same mailboxes.
func TestMailUnverifiedDomainCarriesNoMail(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	ctx := context.Background()
	tenant := &provisioner.TenantInfo{
		Username: "alpha", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{
			{Name: "alpha.example"},
			{Name: "claimed.example", MailRouting: provisioner.MailRoutingLocal, MTASTSMode: "enforce", MailUnverified: true},
		},
		Emails: []provisioner.EmailInfo{
			{Address: "bob@alpha.example", PasswordHash: "{SHA512-CRYPT}hashbob"},
			{Address: "ceo@claimed.example", PasswordHash: "{SHA512-CRYPT}hashceo"},
		},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "info@alpha.example", Destination: "bob@alpha.example"},
			{Source: "billing@claimed.example", Destination: "bob@alpha.example"},
		},
	}
	claimedKey := filepath.Join(dataDir, "dkim", "claimed.example", "phpanel.private")

	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)

	assert.Equal(t, "alpha.example\tOK\n", readMailFile(t, dataDir, "domains"))
	assert.Equal(t, "info@alpha.example\tbob@alpha.example\n", readMailFile(t, dataDir, "aliases"))
	assert.Equal(t,
		"@alpha.example\tbob@alpha.example,ceo@claimed.example\n",
		readMailFile(t, dataDir, "sender_logins"))
	assert.Equal(t, "alpha\talpha,@alpha.example\n", readMailFile(t, dataDir, "login_senders"))
	assert.Empty(t, readMailFile(t, dataDir, "mta-sts"))
	assert.Contains(t, readMailFile(t, dataDir, "mailboxes"), "ceo@claimed.example",
		"the mailbox and its data stay")
	assert.NotContains(t, readMailFile(t, dataDir, filepath.Join("dkim", "signing_keys")), "claimed.example")
	_, err = os.Stat(claimedKey)
	assert.ErrorIs(t, err, os.ErrNotExist, "no key is generated for an unverified domain")

	tenant.Domains[1].MailUnverified = false
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)

	assert.Equal(t, "alpha.example\tOK\nclaimed.example\tOK\n", readMailFile(t, dataDir, "domains"))
	assert.Contains(t, readMailFile(t, dataDir, "aliases"), "billing@claimed.example\tbob@alpha.example\n")
	assert.Contains(t, readMailFile(t, dataDir, "sender_logins"), "@claimed.example\t")
	assert.Equal(t, "alpha\talpha,@alpha.example,@claimed.example\n", readMailFile(t, dataDir, "login_senders"))
	assert.Contains(t, readMailFile(t, dataDir, filepath.Join("dkim", "signing_keys")), "claimed.example\t")
	assert.FileExists(t, claimedKey)
	assert.Equal(t, "claimed.example\tenforce\n", readMailFile(t, dataDir, "mta-sts"))
}

func TestMailUnverifiedRevocation(t *testing.T) {
	for _, routing := range []string{provisioner.MailRoutingLocal, provisioner.MailRoutingRemote} {
		t.Run(routing, func(t *testing.T) {
			dataDir := t.TempDir()
			ctx := context.Background()
			p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
			tenant := senderClaimTenant(t, "alpha", false)
			tenant.Domains[0].MailRouting = routing
			tenant.Emails[0].AutoresponderEnabled = true
			tenant.Emails[0].AutoresponderBody = "Away"
			tenant.Emails[0].AutoresponderSubject = "Vacation"
			tenant.Emails[0].Filters = []provisioner.MailFilterInfo{{
				Enabled: true, Field: "subject", Operator: "contains", Value: "test",
				Action: "redirect", Destination: "copy@example.net",
			}}
			tenant.SpamPolicy.Mode = provisioner.MailSpamModeStandard
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			key := filepath.Join(dataDir, "dkim", "alpha.example", "phpanel.private")
			info, err := os.Stat(key)
			require.NoError(t, err)
			home := filepath.Join(tenant.HomeDir, "Maildir", "alpha.example", "user")
			message := filepath.Join(home, "Maildir", "cur", "saved")
			require.NoError(t, os.MkdirAll(filepath.Dir(message), 0700))
			require.NoError(t, os.WriteFile(message, []byte("saved"), 0600))
			vacation := filepath.Join(home, ".phpanel-autoresponder.sieve")
			filters := filepath.Join(home, ".phpanel-filters.sieve")
			require.FileExists(t, vacation)
			require.FileExists(t, filters)
			tenant.Domains[0].MailUnverified = true
			for _, step := range []string{"revoked", "other tenant", "domain deleted", "restart"} {
				p = mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
				current := tenant
				switch step {
				case "other tenant":
					current = senderClaimTenant(t, "beta", false)
				case "domain deleted":
					tenant.Domains = nil
				}
				_, err = p.Provision(ctx, current)
				require.NoError(t, err, step)
				for _, path := range []string{"domains", "login_senders", "sender_logins", "dkim/signing_keys", "tenants/alpha/spam-settings"} {
					assert.NotContains(t, readMailFile(t, dataDir, path), "alpha.example", "%s: %s", step, path)
				}
				assert.Contains(t, readMailFile(t, dataDir, "mailboxes"), "user@alpha.example")
				assert.FileExists(t, message)
				assert.NoFileExists(t, vacation)
				assert.NoFileExists(t, filters)
			}
			tenant.Domains = []provisioner.DomainInfo{{Name: "alpha.example", MailRouting: routing}}
			_, err = p.Provision(ctx, tenant)
			require.NoError(t, err)
			assert.Contains(t, readMailFile(t, dataDir, "dkim/signing_keys"), "alpha.example\t")
			after, err := os.Stat(key)
			require.NoError(t, err)
			assert.True(t, os.SameFile(info, after))
			assert.FileExists(t, vacation)
			assert.FileExists(t, filters)
			assert.FileExists(t, message)
		})
	}
}

func TestMailUnverifiedCanonicalDomain(t *testing.T) {
	dataDir := t.TempDir()
	tenant := senderClaimTenant(t, "alpha", false)
	tenant.Domains[0].MTASTSMode = "enforce"
	tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: "Alpha.Example.", MailUnverified: true})
	tenant.Emails[0].Address = " User@Alpha.Example "
	tenant.Forwarders = []provisioner.EmailForwarderInfo{{Source: "@alpha.example", Destination: "info@example.net"}}
	p := mail.NewProvisioner(newMockExec(), dataDir)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	for _, path := range []string{"domains", "aliases", "sender_logins", "mta-sts"} {
		assert.Empty(t, readMailFile(t, dataDir, path), path)
	}
	assert.Equal(t, "alpha\talpha\n", readMailFile(t, dataDir, "login_senders"))
	assert.NoDirExists(t, filepath.Join(dataDir, "dkim", "alpha.example "))
	assert.NoDirExists(t, filepath.Join(dataDir, "dkim", "alpha.example"))
}

func TestMailUnverifiedMailboxCannotShareLocalDomain(t *testing.T) {
	for _, first := range []string{"verified", "unverified"} {
		t.Run(first, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			a := senderClaimTenant(t, "alpha", true)
			b := senderClaimTenant(t, "beta", false)
			b.Domains = []provisioner.DomainInfo{{Name: "alpha.example", MailUnverified: true}}
			b.Emails[0].Address = "other@alpha.example"
			if first == "unverified" {
				a, b = b, a
			}
			_, err := p.Provision(context.Background(), a)
			require.NoError(t, err)
			_, err = p.Provision(context.Background(), b)
			require.ErrorContains(t, err, "alpha.example")
			assert.NoDirExists(t, filepath.Join(dataDir, "tenants", b.Username))
		})
	}
}

func TestMailUnverifiedSuspensionDoesNotRefuseRemoteRecipients(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(materializingMailExec(t), dataDir)
	tenant := senderClaimTenant(t, "alpha", false)
	tenant.Emails[0].IncomingSuspended = true
	tenant.Emails[0].OutgoingSuspended = true
	for _, unverified := range []bool{true, false} {
		tenant.Domains[0].MailUnverified = unverified
		_, err := p.Provision(t.Context(), tenant)
		require.NoError(t, err)
		for _, name := range []string{"suspended_recipients", "suspended_transport", "sender_logins"} {
			assert.Equal(t, unverified, readMailFile(t, dataDir, name) == "", name)
		}
		assert.Contains(t, readMailFile(t, dataDir, "suspended_logins"), "user@alpha.example")
	}
}

func TestMailUnverifiedMailboxCannotAuthorizeRetainedKey(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	tenant := senderClaimTenant(t, "alpha", false)
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	tenant.Domains[0].MailUnverified = true
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	other := senderClaimTenant(t, "beta", false)
	other.Domains = append(other.Domains, provisioner.DomainInfo{Name: "alpha.example"})
	_, err = p.Provision(t.Context(), other)
	require.ErrorContains(t, err, "alpha.example")
	assert.Empty(t, readMailFile(t, dataDir, "dkim/signing_keys"))
}

func TestMailUnverifiedForeignMailboxRequiresPublishedPermission(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	tenant := senderClaimTenant(t, "alpha", false)
	tenant.Domains[0].MailUnverified = true
	_, err := p.Provision(t.Context(), tenant)
	require.NoError(t, err)

	// A failed verification pass wrote a fragment but never published it.
	path := filepath.Join(dataDir, "tenants", "alpha", "login_senders")
	require.NoError(t, os.WriteFile(path, []byte("alpha\talpha,@alpha.example\n"), 0600))
	tenant.Domains = nil
	_, err = p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.Empty(t, readMailFile(t, dataDir, "domains"))
	assert.Empty(t, readMailFile(t, dataDir, "sender_logins"))
	assert.Contains(t, readMailFile(t, dataDir, "mailboxes"), "user@alpha.example")
}

func TestMailUnverifiedMailboxCannotUseStaleRouting(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	first := senderClaimTenant(t, "alpha", true)
	_, err := p.Provision(t.Context(), first)
	require.NoError(t, err)
	// A partial withdrawal cleared permissions but left the domain local.
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "tenants", "alpha", "login_senders"), nil, 0600))
	next := senderClaimTenant(t, "beta", false)
	next.Domains = []provisioner.DomainInfo{{Name: "alpha.example", MailUnverified: true}}
	next.Emails[0].Address = "other@alpha.example"
	_, err = p.Provision(t.Context(), next)
	require.ErrorContains(t, err, "alpha.example")
	assert.NoDirExists(t, filepath.Join(dataDir, "tenants", "beta"))
}
