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

// rspamd signs for every domain in its key map. A domain whose last mailbox
// and forwarder left the node, or whose tenant was removed, must drop out of
// it; its key stays on disk so a re-add publishes the same key.
func TestDKIMSigningFollowsMailOnTheNode(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir, mail.WithVmailHome(t.TempDir()))
	ctx := context.Background()
	signing := func() string {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(dataDir, "dkim", "signing_keys"))
		require.NoError(t, err)
		return string(body)
	}
	row := func(domain string) string {
		return domain + "\t" + filepath.Join(dataDir, "dkim", domain, "phpanel.private") + "\n"
	}
	alice := &provisioner.TenantInfo{
		Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains: []provisioner.DomainInfo{{Name: "a.example.com"}, {Name: "b.example.com"}},
		Emails: []provisioner.EmailInfo{
			{Address: "x@a.example.com", PasswordHash: "{SHA512-CRYPT}hashx"},
			{Address: "y@b.example.com", PasswordHash: "{SHA512-CRYPT}hashy"},
		},
	}
	bob := &provisioner.TenantInfo{
		Username: "bob", HomeDir: t.TempDir(), UID: 1002, GID: 1002,
		Domains:    []provisioner.DomainInfo{{Name: "c.example.com"}},
		Forwarders: []provisioner.EmailForwarderInfo{{Source: "info@c.example.com", Destination: "info@elsewhere.example.com"}},
	}
	_, err := p.Provision(ctx, alice)
	require.NoError(t, err)
	_, err = p.Provision(ctx, bob)
	require.NoError(t, err)
	assert.Equal(t, row("a.example.com")+row("b.example.com")+row("c.example.com"), signing())
	bKey := filepath.Join(dataDir, "dkim", "b.example.com", "phpanel.private")
	before, err := os.ReadFile(bKey)
	require.NoError(t, err)

	// b.example.com loses its last mailbox and leaves the tenant.
	alice.Domains = alice.Domains[:1]
	alice.Emails = alice.Emails[:1]
	alice.RemovedDomains = []provisioner.DomainInfo{{Name: "b.example.com"}}
	_, err = p.Provision(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, row("a.example.com")+row("c.example.com"), signing())
	assert.FileExists(t, bKey, "the key stays for a re-add")

	_, err = p.Deprovision(ctx, alice)
	require.NoError(t, err)
	assert.Equal(t, row("c.example.com"), signing())

	// A re-add signs with the key the zone published before.
	bob.Domains = append(bob.Domains, provisioner.DomainInfo{Name: "b.example.com"})
	bob.Emails = []provisioner.EmailInfo{{Address: "z@b.example.com", PasswordHash: "{SHA512-CRYPT}hashz"}}
	_, err = p.Provision(ctx, bob)
	require.NoError(t, err)
	assert.Equal(t, row("b.example.com")+row("c.example.com"), signing())
	after, err := os.ReadFile(bKey)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestDKIMUpgradeKeepsRemoteMailAndDropsEmptyDomains(t *testing.T) {
	for _, routing := range []string{provisioner.MailRoutingLocal, provisioner.MailRoutingRemote} {
		for _, forwarderOnly := range []bool{false, true} {
			t.Run(routing+map[bool]string{false: "/mailbox", true: "/forwarder"}[forwarderOnly], func(t *testing.T) {
				dataDir := t.TempDir()
				vmailHome := t.TempDir()
				exec := newMockExec()
				p := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome))
				tenant := &provisioner.TenantInfo{
					Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
					Domains: []provisioner.DomainInfo{{Name: "example.com", MailRouting: routing}},
				}
				if forwarderOnly {
					tenant.Forwarders = []provisioner.EmailForwarderInfo{{Source: "info@example.com", Destination: "recipient@other.example.com"}}
				} else {
					tenant.Emails = []provisioner.EmailInfo{{Address: "user@example.com", PasswordHash: "{SHA512-CRYPT}testhash"}}
				}
				_, err := p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				signingPath := filepath.Join(dataDir, "dkim", "signing_keys")
				keyPath := filepath.Join(dataDir, "dkim", "example.com", "phpanel.private")
				body, err := os.ReadFile(signingPath)
				require.NoError(t, err)
				assert.Equal(t, "example.com\t"+keyPath+"\n", string(body))
				key, err := os.ReadFile(keyPath)
				require.NoError(t, err)

				// The domain stays hosted after its last mail resource leaves.
				tenant.Emails, tenant.Forwarders = nil, nil
				_, err = p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				body, err = os.ReadFile(signingPath)
				require.NoError(t, err)
				assert.Empty(t, body)

				// Model an upgrade from a map that listed every retained key.
				require.NoError(t, os.WriteFile(signingPath, []byte("example.com\t"+keyPath+"\n"), 0644))
				before := len(exec.History())
				result, err := mail.NewProvisioner(exec, dataDir, mail.WithVmailHome(vmailHome)).Provision(context.Background(), tenant)
				require.NoError(t, err)
				assert.Positive(t, result.Changed)
				body, err = os.ReadFile(signingPath)
				require.NoError(t, err)
				assert.Empty(t, body)
				after, err := os.ReadFile(keyPath)
				require.NoError(t, err)
				assert.Equal(t, key, after)
				reloaded := false
				for _, call := range exec.History()[before:] {
					if call.Command == "systemctl" && len(call.Args) == 2 && call.Args[0] == "reload" && call.Args[1] == "rspamd" {
						reloaded = true
					}
				}
				assert.True(t, reloaded, "a tables-only upgrade must reach the running signer")
			})
		}
	}
}

func TestDKIMCatchAllSigningLifecycle(t *testing.T) {
	for _, routing := range []string{provisioner.MailRoutingLocal, provisioner.MailRoutingRemote} {
		t.Run(routing, func(t *testing.T) {
			dataDir := t.TempDir()
			p := mail.NewProvisioner(newMockExec(), dataDir)
			ctx := context.Background()
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
				Domains: []provisioner.DomainInfo{
					{Name: "catchall.example.com", MailRouting: routing},
					{Name: "empty.example.com"},
				},
				Forwarders: []provisioner.EmailForwarderInfo{
					{Source: "@CATCHALL.Example.com", Destination: "one@destination.example.com"},
					{Source: "@catchall.example.com", Destination: "two@destination.example.com"},
				},
			}
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			keyPath := filepath.Join(dataDir, "dkim", "catchall.example.com", "phpanel.private")
			keyInfo, err := os.Stat(keyPath)
			require.NoError(t, err)
			assert.True(t, keyInfo.Mode().IsRegular())
			row := "catchall.example.com\t" + keyPath + "\n"
			assert.Equal(t, row, readMailFile(t, dataDir, "dkim/signing_keys"))
			assert.NoDirExists(t, filepath.Join(dataDir, "dkim", "empty.example.com"))
			assert.NoDirExists(t, filepath.Join(dataDir, "dkim", "destination.example.com"))
			selector, record, ok, err := p.DKIMRecord("catchall.example.com")
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, "phpanel", selector)
			assert.NotEmpty(t, record)

			// A restart must keep the published key without reporting drift.
			p = mail.NewProvisioner(newMockExec(), dataDir)
			result, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			assert.Zero(t, result.Changed)

			forwarders := tenant.Forwarders
			tenant.Forwarders = nil
			_, err = p.Provision(ctx, tenant)
			require.NoError(t, err)
			assert.Empty(t, readMailFile(t, dataDir, "dkim/signing_keys"))
			assert.FileExists(t, keyPath)

			tenant.Forwarders = forwarders
			_, err = p.Provision(ctx, tenant)
			require.NoError(t, err)
			assert.Equal(t, row, readMailFile(t, dataDir, "dkim/signing_keys"))
			after, err := os.Stat(keyPath)
			require.NoError(t, err)
			assert.True(t, os.SameFile(keyInfo, after), "re-adding the catch-all must reuse its key")
			_, afterRecord, ok, err := p.DKIMRecord("catchall.example.com")
			require.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, record, afterRecord)
		})
	}
}

func TestDKIMCatchAllKeyFailureRetries(t *testing.T) {
	dataDir := t.TempDir()
	ctx := context.Background()
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
		Domains:    []provisioner.DomainInfo{{Name: "catchall.example.com"}},
		Forwarders: []provisioner.EmailForwarderInfo{{Source: "@catchall.example.com", Destination: "user@destination.example.com"}},
	}
	// Block the domain directory so key generation must fail after map publication.
	dkimRoot := filepath.Join(dataDir, "dkim")
	require.NoError(t, os.Mkdir(dkimRoot, 0750))
	blocked := filepath.Join(dkimRoot, "catchall.example.com")
	require.NoError(t, os.WriteFile(blocked, nil, 0600))
	p := mail.NewProvisioner(newMockExec(), dataDir)
	result, err := p.Provision(ctx, tenant)
	require.ErrorContains(t, err, "dkim catchall.example.com")
	assert.Nil(t, result)
	assert.NoFileExists(t, filepath.Join(dkimRoot, "signing_keys"))

	require.NoError(t, os.Remove(blocked))
	p = mail.NewProvisioner(newMockExec(), dataDir)
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)
	keyPath := filepath.Join(dkimRoot, "catchall.example.com", "phpanel.private")
	assert.FileExists(t, keyPath)
	assert.Equal(t, "catchall.example.com\t"+keyPath+"\n", readMailFile(t, dataDir, "dkim/signing_keys"))
}
