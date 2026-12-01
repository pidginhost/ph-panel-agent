package ssl_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestSuspendRejectsInvalidRemovalsBeforeBackoffCleanup(t *testing.T) {
	for _, name := range []string{"", "../outside", "bad\x00name"} {
		t.Run(name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			bundles := acme.NewBundleStore(store)
			failure := &acme.IssueFailure{TenantID: "t-1", Domain: "gone.example.com", Failures: 1}
			require.NoError(t, bundles.PutIssueFailure(failure))

			certDir := t.TempDir()
			goneDir := filepath.Join(certDir, failure.Domain)
			require.NoError(t, os.Mkdir(goneDir, 0o755))
			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
			p.SetBundleStore(bundles)
			tenant := &provisioner.TenantInfo{
				ID: failure.TenantID, Username: "alice",
				RemovedDomains: []provisioner.DomainInfo{{Name: failure.Domain}, {Name: name}},
			}

			_, err = p.Suspend(context.Background(), tenant)
			require.ErrorContains(t, err, "invalid certificate domain")
			assert.DirExists(t, goneDir)
			after, err := bundles.GetIssueFailure(failure.TenantID, failure.Domain)
			require.NoError(t, err)
			assert.Equal(t, failure, after, "a rejected input must not clear retry state")

			tenant.RemovedDomains = tenant.RemovedDomains[:1]
			_, err = p.Suspend(context.Background(), tenant)
			require.NoError(t, err)
			assert.NoDirExists(t, goneDir)
			after, err = bundles.GetIssueFailure(failure.TenantID, failure.Domain)
			require.NoError(t, err)
			assert.Nil(t, after)
		})
	}
}
