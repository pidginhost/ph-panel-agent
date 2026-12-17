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
