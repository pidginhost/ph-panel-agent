package mail_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
)

// Postfix rewrites every envelope sender not in srs_exclude to an SRS
// address. Each sender a tenant may use, on a remote-routed domain or a
// forwarder-only tenant's domain too, keeps its own address so its mail
// stays aligned with its SPF and DKIM.
func TestSRSExcludeListsEveryHostedSender(t *testing.T) {
	dataDir := t.TempDir()
	exec := newMockExec()
	p := mail.NewProvisioner(exec, dataDir)

	_, err := p.Provision(context.Background(), senderPolicyTenant())
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), &provisioner.TenantInfo{
		Username:   "beta",
		HomeDir:    t.TempDir(),
		UID:        1002,
		GID:        1002,
		Domains:    []provisioner.DomainInfo{{Name: "beta.example"}},
		Forwarders: []provisioner.EmailForwarderInfo{{Source: "info@beta.example", Destination: "someone@elsewhere.example"}},
	})
	require.NoError(t, err)

	// A regexp table: Postfix would ask postsrsd for the full address
	// before it looked up an @domain key in a hash map.
	assert.Equal(t,
		`/^(.*@alpha-shop\.example)$/ $1`+"\n"+
			`/^(.*@alpha-web\.example)$/ $1`+"\n"+
			`/^(.*@alpha\.example)$/ $1`+"\n"+
			`/^(.*@beta\.example)$/ $1`+"\n",
		readMailFile(t, dataDir, "srs_exclude"))

	for _, call := range exec.History() {
		if call.Command == "postmap" {
			assert.NotEqual(t, "srs_exclude", filepath.Base(call.Args[0]), "a regexp table is not compiled")
		}
	}
}

// A domain that leaves the node is rewritten again, since nothing here may
// send as it any more.
func TestSRSExcludeWithdrawsRemovedDomains(t *testing.T) {
	dataDir := t.TempDir()
	p := mail.NewProvisioner(newMockExec(), dataDir)

	tenant := senderPolicyTenant()
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Domains = tenant.Domains[:1]
	tenant.Forwarders = nil
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, `/^(.*@alpha\.example)$/ $1`+"\n", readMailFile(t, dataDir, "srs_exclude"))

	_, err = p.Deprovision(context.Background(), &provisioner.TenantInfo{Username: tenant.Username})
	require.NoError(t, err)
	assert.Empty(t, readMailFile(t, dataDir, "srs_exclude"))
}
