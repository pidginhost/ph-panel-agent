package mail_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/mail"
)

func senderPolicyTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "alpha",
		HomeDir:  "/home/alpha",
		UID:      1001,
		GID:      1001,
		Domains: []provisioner.DomainInfo{
			{Name: "Alpha.Example"},
			{Name: "alpha-shop.example", MailRouting: provisioner.MailRoutingRemote},
			{Name: "alpha-web.example"},
		},
		Emails: []provisioner.EmailInfo{
			{Address: "Bob@Alpha.Example", PasswordHash: "{SHA512-CRYPT}hashbob"},
			{Address: "alice@alpha.example", PasswordHash: "{SHA512-CRYPT}hashalice"},
		},
		Forwarders: []provisioner.EmailForwarderInfo{
			{Source: "info@alpha-web.example", Destination: "alice@alpha.example"},
		},
	}
}

func readMailFile(t *testing.T, dataDir, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dataDir, name))
	require.NoError(t, err)
	return string(body)
}

// Every domain the tenant owns belongs to all of its mailbox logins, for
// authenticated submission, and to its Linux account, for local sendmail.
func TestSenderMapsCoverEveryOwnedDomain(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	_, err := p.Provision(context.Background(), senderPolicyTenant())
	require.NoError(t, err)

	assert.Equal(t,
		"@alpha-shop.example\talice@alpha.example,bob@alpha.example\n"+
			"@alpha-web.example\talice@alpha.example,bob@alpha.example\n"+
			"@alpha.example\talice@alpha.example,bob@alpha.example\n",
		readMailFile(t, dataDir, "sender_logins"))
	assert.Equal(t,
		"alpha\talpha,@alpha-shop.example,@alpha-web.example,@alpha.example\n",
		readMailFile(t, dataDir, "login_senders"))

	var compiled []string
	for _, call := range exec.History() {
		if call.Command == "postmap" {
			compiled = append(compiled, filepath.Base(call.Args[0]))
		}
	}
	assert.Contains(t, compiled, "sender_logins")
	assert.Contains(t, compiled, "login_senders")
}

// Two tenants cannot both own a domain's envelope senders. The second claim
// fails before its fragments are written, like a duplicate mailbox.
func TestSenderMapsRefuseCrossTenantDomainClaim(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)

	_, err := p.Provision(context.Background(), senderPolicyTenant())
	require.NoError(t, err)
	before := readMailFile(t, dataDir, "sender_logins")

	_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "mallory",
		HomeDir:  "/home/mallory",
		UID:      1002,
		GID:      1002,
		Domains:  []provisioner.DomainInfo{{Name: "mallory.example"}, {Name: "alpha.example"}},
		Emails: []provisioner.EmailInfo{
			{Address: "eve@mallory.example", PasswordHash: "{SHA512-CRYPT}hasheve"},
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate sender_logins key")
	assert.Contains(t, err.Error(), "@alpha.example")
	assert.NoFileExists(t, filepath.Join(dataDir, "tenants", "mallory", "sender_logins"))
	assert.Equal(t, before, readMailFile(t, dataDir, "sender_logins"))
	assert.NotContains(t, readMailFile(t, dataDir, "login_senders"), "mallory")
}

func senderClaimTenant(t *testing.T, name string, forwarderOnly bool) *provisioner.TenantInfo {
	t.Helper()
	tenant := &provisioner.TenantInfo{
		Username: name,
		HomeDir:  t.TempDir(),
		UID:      1001,
		GID:      1001,
		Domains:  []provisioner.DomainInfo{{Name: name + ".example"}},
	}
	if forwarderOnly {
		tenant.Forwarders = []provisioner.EmailForwarderInfo{
			{Source: "info@" + name + ".example", Destination: "recipient@example.net"},
		}
	} else {
		tenant.Emails = []provisioner.EmailInfo{
			{Address: "user@" + name + ".example", PasswordHash: "{SHA512-CRYPT}hash"},
		}
	}
	return tenant
}

func TestSenderMapsRefuseForwarderDomainClaimsBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name           string
		firstForwarder bool
		nextForwarder  bool
	}{
		{name: "mailbox then forwarder", nextForwarder: true},
		{name: "forwarder then mailbox", firstForwarder: true},
		{name: "forwarder then forwarder", firstForwarder: true, nextForwarder: true},
	} {
		for _, update := range []bool{false, true} {
			name := tc.name + "/create"
			if update {
				name = tc.name + "/update"
			}
			t.Run(name, func(t *testing.T) {
				dataDir := t.TempDir()
				exec := newMockExec()
				p := mail.NewProvisioner(exec, dataDir)
				first := senderClaimTenant(t, "alpha", tc.firstForwarder)
				// Remote routing must not exempt a domain from sender ownership.
				first.Domains = append(first.Domains, provisioner.DomainInfo{
					Name: "Shared.Example", MailRouting: provisioner.MailRoutingRemote,
				})
				_, err := p.Provision(context.Background(), first)
				require.NoError(t, err)

				next := senderClaimTenant(t, "beta", tc.nextForwarder)
				td := filepath.Join(dataDir, "tenants", next.Username)
				fragments := make(map[string]string)
				if update {
					_, err = p.Provision(context.Background(), next)
					require.NoError(t, err)
					entries, err := os.ReadDir(td)
					require.NoError(t, err)
					for _, entry := range entries {
						fragments[entry.Name()] = readMailFile(t, td, entry.Name())
					}
				}
				beforeSMTP := readMailFile(t, dataDir, "sender_logins")
				beforeLocal := readMailFile(t, dataDir, "login_senders")
				commands := len(exec.History())
				next.Domains = append(next.Domains, provisioner.DomainInfo{Name: "shared.example"})
				_, err = p.Provision(context.Background(), next)
				require.ErrorContains(t, err, "@shared.example")
				assert.Len(t, exec.History(), commands, "rejection must precede postmap and reload")
				assert.Equal(t, beforeSMTP, readMailFile(t, dataDir, "sender_logins"))
				assert.Equal(t, beforeLocal, readMailFile(t, dataDir, "login_senders"))
				if update {
					entries, err := os.ReadDir(td)
					require.NoError(t, err)
					assert.Len(t, entries, len(fragments))
					for name, body := range fragments {
						assert.Equal(t, body, readMailFile(t, td, name), name)
					}
				} else {
					assert.NoDirExists(t, td)
				}
				_, err = p.Provision(context.Background(), first)
				require.NoError(t, err, "a rejected claim must not block the owner")
			})
		}
	}
}

func TestSenderClaimsIgnoreTenantsWithoutMail(t *testing.T) {
	for _, tc := range []struct {
		name       string
		emptyFirst bool
	}{
		{name: "empty second"},
		{name: "empty first", emptyFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			active := senderClaimTenant(t, "alpha", true)
			empty := senderClaimTenant(t, "beta", true)
			empty.Forwarders = nil
			empty.Domains = active.Domains
			tenants := []*provisioner.TenantInfo{active, empty}
			if tc.emptyFirst {
				tenants[0], tenants[1] = tenants[1], tenants[0]
			}
			for _, tenant := range tenants {
				_, err := p.Provision(context.Background(), tenant)
				require.NoError(t, err)
			}
			assert.Equal(t, "alpha\talpha,@alpha.example\n", readMailFile(t, dataDir, "login_senders"))
		})
	}
}

func TestSenderClaimsIgnoreUnrelatedForwarderConflicts(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	for _, name := range []string{"alpha", "beta"} {
		_, err := p.Provision(context.Background(), senderClaimTenant(t, name, true))
		require.NoError(t, err)
	}
	// An earlier pass could publish overlapping local permissions without
	// any SMTP login rows. An unrelated tenant must still reconcile.
	require.NoError(t, os.WriteFile(filepath.Join(dataDir, "tenants", "beta", "login_senders"),
		[]byte("beta\tbeta,@alpha.example,@beta.example\n"), 0644))
	_, err := p.Provision(context.Background(), senderClaimTenant(t, "gamma", true))
	require.NoError(t, err)
	assert.Contains(t, readMailFile(t, dataDir, "login_senders"), "gamma\tgamma,@gamma.example\n")
}

func TestSenderClaimsRetainPartiallyWrittenPermissions(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	alpha := senderClaimTenant(t, "alpha", false)
	_, err := p.Provision(context.Background(), alpha)
	require.NoError(t, err)
	// A failed write can leave the SMTP fragment ahead of the local one.
	path := filepath.Join(dataDir, "tenants", "alpha", "sender_logins")
	require.NoError(t, os.WriteFile(path, []byte(
		"@alpha.example\tuser@alpha.example\n@shared.example\tuser@alpha.example\n"), 0644))
	beta := senderClaimTenant(t, "beta", true)
	beta.Domains = append(beta.Domains, provisioner.DomainInfo{Name: "shared.example"})
	_, err = p.Provision(context.Background(), beta)
	require.ErrorContains(t, err, "@shared.example")
	assert.NoDirExists(t, filepath.Join(dataDir, "tenants", "beta"))

	// Reconciliation can withdraw the unfinished claim before a new owner.
	_, err = p.Provision(context.Background(), alpha)
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), beta)
	require.NoError(t, err)
}

func TestSenderClaimsPrecedeOtherMailFragments(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	td := filepath.Join(dataDir, "tenants", "alpha")
	blocked := filepath.Join(td, "login_senders")
	require.NoError(t, os.MkdirAll(blocked, 0750))
	_, err := p.Provision(context.Background(), senderClaimTenant(t, "alpha", false))
	require.ErrorContains(t, err, "local_login_sender_maps")
	for _, name := range []string{"virtual_alias_maps", "virtual_mailbox_maps", "dovecot-users", "domains"} {
		assert.NoFileExists(t, filepath.Join(td, name))
	}
	require.NoError(t, os.Remove(blocked))
	_, err = p.Provision(context.Background(), senderClaimTenant(t, "alpha", false))
	require.NoError(t, err)
}

func TestSenderClaimsRejectUnknownLocalPermissionsBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		unreadable bool
	}{
		{name: "missing senders", body: "alpha\n"},
		{name: "wrong account", body: "beta\tbeta,@alpha.example\n"},
		{name: "invalid domain", body: "alpha\talpha,@invalid\n"},
		{name: "unreadable", unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			_, err := p.Provision(context.Background(), senderClaimTenant(t, "alpha", true))
			require.NoError(t, err)
			path := filepath.Join(dataDir, "tenants", "alpha", "login_senders")
			if tc.unreadable {
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Mkdir(path, 0750))
			} else {
				require.NoError(t, os.WriteFile(path, []byte(tc.body), 0644))
			}
			before := readMailFile(t, dataDir, "login_senders")
			_, err = p.Provision(context.Background(), senderClaimTenant(t, "beta", true))
			require.ErrorContains(t, err, "login_senders")
			assert.NoDirExists(t, filepath.Join(dataDir, "tenants", "beta"))
			assert.Equal(t, before, readMailFile(t, dataDir, "login_senders"))
		})
	}
}

// A tenant without mailboxes or forwarders on the node gets no rows: no
// login can claim its domains and its sendmail is refused as unknown.
func TestSenderMapsOmitTenantWithoutMail(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))

	tenant := senderPolicyTenant()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Emails = nil
	tenant.Forwarders = nil
	tenant.RemovedEmails = []provisioner.EmailInfo{{Address: "alice@alpha.example"}, {Address: "bob@alpha.example"}}
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Empty(t, readMailFile(t, dataDir, "sender_logins"))
	assert.Empty(t, readMailFile(t, dataDir, "login_senders"))
}

// Forwarders alone give the account its domains for local sendmail, but
// there is no login to own them on submission.
func TestSenderMapsForwarderOnlyTenant(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)

	tenant := senderPolicyTenant()
	tenant.Emails = nil
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Empty(t, readMailFile(t, dataDir, "sender_logins"))
	assert.Equal(t,
		"alpha\talpha,@alpha-shop.example,@alpha-web.example,@alpha.example\n",
		readMailFile(t, dataDir, "login_senders"))
}

// Removing a domain withdraws its rows, and a renamed mailbox stops owning
// the tenant's senders under its old login.
func TestSenderMapsFollowDomainRemovalAndMailboxRename(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))

	tenant := senderPolicyTenant()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Domains = tenant.Domains[:1]
	tenant.Forwarders = nil
	tenant.Emails = []provisioner.EmailInfo{
		{Address: "carol@alpha.example", PasswordHash: "{SHA512-CRYPT}hashcarol"},
		{Address: "bob@alpha.example", PasswordHash: "{SHA512-CRYPT}hashbob"},
	}
	tenant.RemovedEmails = []provisioner.EmailInfo{{Address: "alice@alpha.example"}}
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t, "@alpha.example\tbob@alpha.example,carol@alpha.example\n",
		readMailFile(t, dataDir, "sender_logins"))
	assert.Equal(t, "alpha\talpha,@alpha.example\n", readMailFile(t, dataDir, "login_senders"))
}

// A mailbox kept on a domain the tenant no longer owns may still send as
// itself, but the tenant gets no claim on the rest of that domain.
func TestSenderMapsKeepForeignMailboxAddressOnly(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)

	tenant := senderPolicyTenant()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Domains = []provisioner.DomainInfo{{Name: "alpha-web.example"}}
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Equal(t,
		"@alpha-web.example\talice@alpha.example,bob@alpha.example\n"+
			"alice@alpha.example\talice@alpha.example,bob@alpha.example\n"+
			"bob@alpha.example\talice@alpha.example,bob@alpha.example\n",
		readMailFile(t, dataDir, "sender_logins"))
	assert.Equal(t,
		"alpha\talpha,@alpha-web.example,alice@alpha.example,bob@alpha.example\n",
		readMailFile(t, dataDir, "login_senders"))

	// The new owner of the domain claims it without conflicting with the
	// kept addresses.
	_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "beta",
		HomeDir:  "/home/beta",
		UID:      1003,
		GID:      1003,
		Domains:  []provisioner.DomainInfo{{Name: "alpha.example"}},
		Emails: []provisioner.EmailInfo{
			{Address: "dave@alpha.example", PasswordHash: "{SHA512-CRYPT}hashdave"},
		},
	})
	require.NoError(t, err)
	assert.Contains(t, readMailFile(t, dataDir, "sender_logins"), "@alpha.example\tdave@alpha.example\n")
}

func TestSenderMapsDropDeprovisionedTenant(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))

	tenant := senderPolicyTenant()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)

	assert.Empty(t, readMailFile(t, dataDir, "sender_logins"))
	assert.Empty(t, readMailFile(t, dataDir, "login_senders"))
}
