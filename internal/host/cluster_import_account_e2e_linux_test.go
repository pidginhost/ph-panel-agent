//go:build linux

package host

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// TestEnsureClusterImportAccountE2E creates the real account with the host's
// useradd. It changes the host's account database, so it only runs on a
// disposable box: set PHPANEL_CLUSTER_IMPORT_E2E=1 and run as root.
func TestEnsureClusterImportAccountE2E(t *testing.T) {
	if os.Getenv("PHPANEL_CLUSTER_IMPORT_E2E") != "1" {
		t.Skip("set PHPANEL_CLUSTER_IMPORT_E2E=1 on a disposable host to create the cluster import account")
	}
	if os.Geteuid() != 0 {
		t.Skip("creating an account needs root")
	}
	ctx := context.Background()
	require.NoError(t, ensureClusterImportAccount(ctx))
	require.NoError(t, ensureClusterImportAccount(ctx), "a second bootstrap keeps the account")

	cred, err := tenantcmd.LookupAccount(tenantcmd.ClusterImportAccount)
	require.NoError(t, err)
	require.NoError(t, platform.CheckTenantIDs(cred.UID, cred.GID), "tenantcmd must accept the account")

	entry, err := exec.CommandContext(ctx, "getent", "passwd", tenantcmd.ClusterImportAccount).Output()
	require.NoError(t, err)
	fields := strings.Split(strings.TrimSpace(string(entry)), ":")
	require.Len(t, fields, 7)
	require.Equal(t, "/nonexistent", fields[5])
	require.Equal(t, "/usr/sbin/nologin", fields[6])
	_, err = os.Stat("/nonexistent")
	require.True(t, os.IsNotExist(err), "the account must not get a home")
}
