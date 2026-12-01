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

// Postfix consults every tenant's forwarders for every recipient, so a
// forwarder on another tenant's domain intercepts that tenant's mail. The
// attacker's provision must fail before any of its fragments or the
// node-wide aggregates change.
func TestMailProvisionRejectsForwarderOnAnotherTenantsDomain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		forwarder provisioner.EmailForwarderInfo
	}{
		{"exact address", provisioner.EmailForwarderInfo{Source: "ceo@victim.example", Destination: "x@evil.example"}},
		{"catch-all", provisioner.EmailForwarderInfo{Source: "@victim.example", Destination: "x@evil.example"}},
		{"row injected through the source", provisioner.EmailForwarderInfo{Source: "ceo@victim.example\tx@evil.example\nsales@attacker.example", Destination: "x@evil.example"}},
		{"row injected through the destination", provisioner.EmailForwarderInfo{Source: "sales@attacker.example", Destination: "x@evil.example\nceo@victim.example x@evil.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)

			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "victim",
				HomeDir:  "/home/victim",
				UID:      1001,
				GID:      1001,
				Domains:  []provisioner.DomainInfo{{Name: "victim.example"}},
				Emails:   []provisioner.EmailInfo{{Address: "ceo@victim.example", PasswordHash: "{SHA512-CRYPT}hashceo"}},
			})
			require.NoError(t, err)
			aliasesBefore, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
			require.NoError(t, err)

			_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
				Username:   "attacker",
				HomeDir:    "/home/attacker",
				UID:        1002,
				GID:        1002,
				Domains:    []provisioner.DomainInfo{{Name: "attacker.example"}},
				Emails:     []provisioner.EmailInfo{{Address: "me@attacker.example", PasswordHash: "{SHA512-CRYPT}hashme"}},
				Forwarders: []provisioner.EmailForwarderInfo{tc.forwarder},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "virtual_alias_maps")

			attackerDir := filepath.Join(dataDir, "tenants", "attacker")
			for _, fragment := range []string{"virtual_alias_maps", "dovecot-users", "virtual_mailbox_maps", "domains"} {
				assert.NoFileExists(t, filepath.Join(attackerDir, fragment),
					"a rejected forwarder must not leave any tenant fragment behind")
			}
			aliasesAfter, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
			require.NoError(t, err)
			assert.Equal(t, string(aliasesBefore), string(aliasesAfter))
		})
	}
}

// Postfix accepts mail for every domain any tenant lists in
// virtual_mailbox_domains, so a mailbox on a domain the tenant does not own
// makes that domain local for the whole node and bounces every other
// tenant's mail to it. The provision must fail before any fragment or
// aggregate changes.
func TestMailProvisionRejectsMailboxOnDomainTenantDoesNotOwn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		domains  []provisioner.DomainInfo
		address  string
		rejected string
	}{
		{"foreign domain", []provisioner.DomainInfo{{Name: "attacker.example"}}, "x@foreign.example", "x@foreign.example"},
		{"another tenant's domain", []provisioner.DomainInfo{{Name: "attacker.example"}}, "Nobody@Victim.Example", "nobody@victim.example"},
		{"subdomain of own domain", []provisioner.DomainInfo{{Name: "attacker.example"}}, "x@mail.attacker.example", "x@mail.attacker.example"},
		{"own domain as a suffix", []provisioner.DomainInfo{{Name: "attacker.example"}}, "x@notattacker.example", "x@notattacker.example"},
		{"tenant without domains", nil, "x@attacker.example", "me@attacker.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "victim", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
				Domains: []provisioner.DomainInfo{{Name: "victim.example"}},
				Emails:  []provisioner.EmailInfo{{Address: "ceo@victim.example", PasswordHash: "{SHA512-CRYPT}hashceo"}},
			})
			require.NoError(t, err)
			read := func(name string) string {
				body, readErr := os.ReadFile(filepath.Join(dataDir, name))
				require.NoError(t, readErr)
				return string(body)
			}
			domainsBefore, mailboxesBefore := read("domains"), read("mailboxes")

			home := t.TempDir()
			_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "attacker", HomeDir: home, UID: 1002, GID: 1002,
				Domains: tc.domains,
				Emails: []provisioner.EmailInfo{
					{Address: "me@attacker.example", PasswordHash: "{SHA512-CRYPT}hashme"},
					{Address: tc.address, PasswordHash: "{SHA512-CRYPT}hashx", AutoresponderEnabled: true, AutoresponderSubject: "Away", AutoresponderBody: "Back soon."},
				},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not one of the tenant's domains")
			assert.Contains(t, err.Error(), tc.rejected)

			attackerDir := filepath.Join(dataDir, "tenants", "attacker")
			for _, fragment := range []string{"virtual_alias_maps", "dovecot-users", "virtual_mailbox_maps", "virtual_uid_map", "domains"} {
				assert.NoFileExists(t, filepath.Join(attackerDir, fragment),
					"a rejected mailbox must not leave any tenant fragment behind")
			}
			assert.NoDirExists(t, filepath.Join(home, "Maildir"), "no Sieve script is written for a rejected pass")
			assert.Equal(t, domainsBefore, read("domains"))
			assert.Equal(t, mailboxesBefore, read("mailboxes"))
			assert.NoDirExists(t, filepath.Join(dataDir, "dkim", "foreign.example"))
		})
	}
}

type recordingEmitter struct{ events []mail.Warning }

func (r *recordingEmitter) EmitMailWarning(w mail.Warning) { r.events = append(r.events, w) }

// Before mailbox domains were checked, deleting a domain left its mailboxes
// in desired state. Refusing them after an upgrade would stop the tenant's
// whole mail pass, so a mailbox its last good pass published keeps working
// with a warning. A mailbox new to a domain the tenant does not own is still
// refused, and a removed one cannot come back on it.
func TestMailProvisionKeepsProvisionedMailboxOnDomainTenantNoLongerOwns(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	events := &recordingEmitter{}
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithEventEmitter(events))
	kept := provisioner.EmailInfo{Address: "a@kept.example", PasswordHash: "{SHA512-CRYPT}hasha"}
	stale := provisioner.EmailInfo{Address: "Old@Gone.Example", PasswordHash: "{SHA512-CRYPT}hashold"}
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "kept.example"}, {Name: "gone.example"}},
		Emails:  []provisioner.EmailInfo{kept, stale},
	}
	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Empty(t, events.events)
	read := func(name string) string {
		body, readErr := os.ReadFile(filepath.Join(dataDir, name))
		require.NoError(t, readErr)
		return string(body)
	}

	// The domain is deleted and the panel has not removed its mailbox yet.
	tenant.Domains = []provisioner.DomainInfo{{Name: "kept.example"}}
	tenant.Emails = []provisioner.EmailInfo{kept, {Address: stale.Address, PasswordHash: "{SHA512-CRYPT}hashnew"}}
	for range 2 {
		_, err = p.Provision(ctx, tenant)
		require.NoError(t, err, "an already provisioned mailbox must not stop the tenant's mail")
	}
	assert.Contains(t, read("passwd"), "old@gone.example:{SHA512-CRYPT}hashnew:")
	require.Len(t, events.events, 1, "warn once, not on every reconcile")
	assert.Equal(t, "mail_foreign_domain_mailbox", events.events[0].Type)
	assert.Equal(t, map[string]string{
		"tenant_id": "t1", "username": "alice", "mailbox": "old@gone.example", "domain": "gone.example",
	}, events.events[0].Metadata)

	withNew := *tenant
	withNew.Emails = append([]provisioner.EmailInfo{}, tenant.Emails...)
	withNew.Emails = append(withNew.Emails, provisioner.EmailInfo{Address: "new@gone.example", PasswordHash: "{SHA512-CRYPT}hashx"})
	_, err = p.Provision(ctx, &withNew)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"new@gone.example": domain "gone.example" is not one of the tenant's domains`)

	tenant.Emails = []provisioner.EmailInfo{kept}
	tenant.RemovedEmails = []provisioner.EmailInfo{{Address: stale.Address}}
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)
	tenant.Emails, tenant.RemovedEmails = []provisioner.EmailInfo{kept, stale}, nil
	_, err = p.Provision(ctx, tenant)
	require.Error(t, err, "a removed mailbox cannot come back on a domain the tenant lost")
	assert.Contains(t, err.Error(), "not one of the tenant's domains")
	assert.NotContains(t, read("passwd"), "old@gone.example")
}

func TestMailProvisionDoesNotGrandfatherUnpublishedMailbox(t *testing.T) {
	dataDir, home := t.TempDir(), t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(home, "Maildir")))
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: home, UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "example.com"}},
		Emails: []provisioner.EmailInfo{{Address: "alice@example.com", PasswordHash: "$2y$10$hash",
			AutoresponderEnabled: true, AutoresponderSubject: "Away", AutoresponderBody: "Back soon."}},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.FileExists(t, filepath.Join(dataDir, "tenants", "alice", "virtual_mailbox_maps"))
	assert.NoFileExists(t, filepath.Join(dataDir, "mailboxes"))
	require.NoError(t, os.Remove(filepath.Join(home, "Maildir")))
	tenant.Domains = nil
	_, err = p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "not one of the tenant's domains")
	assert.NoFileExists(t, filepath.Join(dataDir, "mailboxes"))
}

func TestMailProvisionMailboxConflictKeepsOtherTenantsReconcilable(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	tenant := func(username string) *provisioner.TenantInfo {
		return &provisioner.TenantInfo{
			Username: username, HomeDir: t.TempDir(), UID: 1001, GID: 1001,
			Domains: []provisioner.DomainInfo{{Name: "example.com"}},
			Emails:  []provisioner.EmailInfo{{Address: "alice@example.com", PasswordHash: "$2y$10$hash"}},
		}
	}
	owner := tenant("alice")
	_, err := p.Provision(context.Background(), owner)
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), tenant("bob"))
	require.Error(t, err)
	assert.NoFileExists(t, filepath.Join(dataDir, "tenants", "bob", "virtual_mailbox_maps"))
	_, err = p.Provision(context.Background(), owner)
	require.NoError(t, err)
}

// Two tenants whose desired state both lists a domain must not both claim
// the same alias: postmap would keep whichever row came first and silently
// drop the other, as the mailbox and owner maps already refuse.
func TestMailProvisionRejectsAliasClaimedByAnotherTenant(t *testing.T) {
	for _, source := range []string{"sales@example.com", "@example.com"} {
		t.Run(source, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			tenant := func(name string, uid int, destination string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{
					Username: name, HomeDir: "/home/" + name, UID: uid, GID: uid,
					Domains:    []provisioner.DomainInfo{{Name: "example.com"}},
					Forwarders: []provisioner.EmailForwarderInfo{{Source: source, Destination: destination}},
				}
			}
			_, err := p.Provision(context.Background(), tenant("beta", 1002, "beta@example.com"))
			require.NoError(t, err)
			aliasesBefore, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
			require.NoError(t, err)

			_, err = p.Provision(context.Background(), tenant("alpha", 1001, "alpha@example.com"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "duplicate virtual_alias_maps key")
			assert.Contains(t, err.Error(), source)
			assert.Contains(t, err.Error(), `"alpha"`)
			assert.Contains(t, err.Error(), `"beta"`)

			aliasesAfter, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
			require.NoError(t, err)
			assert.Equal(t, string(aliasesBefore), string(aliasesAfter))
			assert.NoFileExists(t, filepath.Join(dataDir, "tenants", "alpha", "virtual_alias_maps"),
				"a rejected claim must not poison the next tenant's aggregate rebuild")
			_, err = p.Provision(context.Background(), tenant("beta", 1002, "beta@example.com"))
			require.NoError(t, err, "the established owner must still reconcile")
		})
	}
}

func TestMailProvisionKeepsLastGoodFragmentsWhenForwarderIsRejected(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)
	tenant := &provisioner.TenantInfo{
		Username:   "alice",
		HomeDir:    "/home/alice",
		UID:        1001,
		GID:        1001,
		Domains:    []provisioner.DomainInfo{{Name: "own.example"}},
		Emails:     []provisioner.EmailInfo{{Address: "alice@own.example", PasswordHash: "{SHA512-CRYPT}hashalice"}},
		Forwarders: []provisioner.EmailForwarderInfo{{Source: "sales@own.example", Destination: "alice@own.example"}},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenantDir := filepath.Join(dataDir, "tenants", "alice")
	read := func(name string) string {
		body, err := os.ReadFile(filepath.Join(tenantDir, name))
		require.NoError(t, err)
		return string(body)
	}
	passwdBefore, aliasesBefore := read("dovecot-users"), read("virtual_alias_maps")

	tenant.Emails = append(tenant.Emails, provisioner.EmailInfo{Address: "bob@own.example", PasswordHash: "{SHA512-CRYPT}hashbob"})
	tenant.Forwarders = append(tenant.Forwarders, provisioner.EmailForwarderInfo{Source: "@victim.example", Destination: "x@evil.example"})
	_, err = p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not one of the tenant's domains")

	assert.Equal(t, passwdBefore, read("dovecot-users"), "the new mailbox must wait until the forwarders are valid")
	assert.Equal(t, aliasesBefore, read("virtual_alias_maps"))
}

func TestMailProvisionRejectedMailboxCannotPublishPendingAliases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*provisioner.TenantInfo)
	}{
		{"unsupported local part", func(tenant *provisioner.TenantInfo) { tenant.Emails[0].Address = "o'brien@own.example" }},
		{"unsupported domain", func(tenant *provisioner.TenantInfo) { tenant.Emails[0].Address = "alice@localhost" }},
		{"invalid password hash", func(tenant *provisioner.TenantInfo) { tenant.Emails[0].PasswordHash = "" }},
		{"invalid owner", func(tenant *provisioner.TenantInfo) { tenant.UID = 0 }},
		{"invalid home", func(tenant *provisioner.TenantInfo) { tenant.HomeDir = "relative" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
				Domains:    []provisioner.DomainInfo{{Name: "own.example"}},
				Emails:     []provisioner.EmailInfo{{Address: "alice@own.example", PasswordHash: "{SHA512-CRYPT}hashalice"}},
				Forwarders: []provisioner.EmailForwarderInfo{{Source: "sales@own.example", Destination: "alice@own.example"}},
			}
			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)

			read := func(name string) []byte {
				body, readErr := os.ReadFile(filepath.Join(dataDir, name))
				require.NoError(t, readErr)
				return body
			}
			aliasesBefore := read("aliases")
			passwdBefore := read("passwd")
			tenant.Forwarders[0].Destination = "changed@elsewhere.example"
			original := *tenant
			original.Emails = append([]provisioner.EmailInfo(nil), tenant.Emails...)
			tc.mutate(tenant)
			_, err = p.Provision(context.Background(), tenant)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "dovecot-users")
			assert.Equal(t, aliasesBefore, read("tenants/alice/virtual_alias_maps"))
			assert.Equal(t, passwdBefore, read("tenants/alice/dovecot-users"))

			// A different tenant rebuilds every aggregate from disk. It must
			// not publish aliases from the rejected tenant's partial pass.
			_, err = p.Provision(context.Background(), &provisioner.TenantInfo{Username: "bob"})
			require.NoError(t, err)
			assert.Equal(t, aliasesBefore, read("aliases"))
			assert.Equal(t, passwdBefore, read("passwd"))

			_, err = p.Provision(context.Background(), &original)
			require.NoError(t, err)
			assert.Contains(t, string(read("aliases")), "changed@elsewhere.example")
		})
	}
}
