package tenantcmd_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

type idLookup struct {
	uid, gid int
	err      error
}

func (l idLookup) LookupUserIDs(context.Context, string) (int, int, error) {
	return l.uid, l.gid, l.err
}

func TestResolverResolvesATenantAccount(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)

	tenant, err := tenantcmd.Resolver{Lookup: idLookup{uid: floor.UID, gid: floor.GID + 1}}.Resolve(context.Background(), "alice")
	require.NoError(t, err)
	assert.Equal(t, "alice", tenant.Username())
	assert.Equal(t, floor.UID, tenant.UID())
	assert.Equal(t, floor.GID+1, tenant.GID())
}

// Every command the agent runs as a tenant takes its account from Resolve, so
// a name that is reserved, or that maps to root or a host service account,
// must never come back as a tenant.
func TestResolverRefusesAccountsThatAreNotTenants(t *testing.T) {
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		username string
		lookup   tenantcmd.IDLookup
	}{
		{name: "reserved name", username: "www-data"},
		{name: "reserved name with a platform", username: "root", lookup: idLookup{uid: floor.UID, gid: floor.GID}},
		{name: "path syntax", username: "../alice"},
		{name: "system uid", username: "alice", lookup: idLookup{uid: 33, gid: floor.GID}},
		{name: "system gid", username: "alice", lookup: idLookup{uid: floor.UID, gid: 42}},
		{name: "root", username: "alice", lookup: idLookup{}},
		{name: "does not resolve", username: "alice", lookup: idLookup{err: errors.New("unknown user alice")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant, err := tenantcmd.Resolver{Lookup: tc.lookup}.Resolve(context.Background(), tc.username)
			require.Error(t, err)
			assert.Empty(t, tenant.Username())
		})
	}
}

// A development box has no platform to look ids up with; the name checks
// still apply and the ids stay zero.
func TestResolverWithoutPlatformLeavesIDsZero(t *testing.T) {
	tenant, err := tenantcmd.Resolver{}.Resolve(context.Background(), "alice")
	require.NoError(t, err)
	assert.Equal(t, "alice", tenant.Username())
	assert.Zero(t, tenant.UID())
	assert.Zero(t, tenant.GID())
}

// fakeSudo puts a sudo first on PATH that runs body instead of switching user.
func fakeSudo(t *testing.T, body string) {
	t.Helper()
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func resolvedTenant(t *testing.T, username string) tenantcmd.Tenant {
	t.Helper()
	tenant, err := tenantcmd.Resolver{}.Resolve(context.Background(), username)
	require.NoError(t, err)
	return tenant
}

func tenantSpec() tenantcmd.Spec {
	return tenantcmd.Spec{Timeout: 10 * time.Second, StdoutLimit: 1 << 10, StderrLimit: 1 << 10}
}

func TestRunAsTenantRunsTheCommandThroughSudo(t *testing.T) {
	fakeSudo(t, `printf '%s\n' "$@"`)

	stdout, _, err := tenantcmd.RunAsTenant(context.Background(), resolvedTenant(t, "alice"), tenantSpec(), "wp", "plugin", "list")
	require.NoError(t, err)
	assert.Equal(t, "-u\nalice\n--\nwp\nplugin\nlist\n", stdout)
}

// The environment reaches sudo only as spec.Env, and its variable names, not
// values, go on the command line for sudo to keep.
func TestRunAsTenantPreservesOnlyTheGivenEnvironment(t *testing.T) {
	fakeSudo(t, `printf '%s\n' "$1"; printf '%s|%s\n' "$DOCROOT" "$PHPANEL_TEST_AGENT_SECRET"`)
	t.Setenv("PHPANEL_TEST_AGENT_SECRET", "agent-only")

	spec := tenantSpec()
	spec.Env = []string{"DOCROOT=/home/alice/public_html", "DB_PASS=db-secret"}
	stdout, _, err := tenantcmd.RunAsTenant(context.Background(), resolvedTenant(t, "alice"), spec, "/bin/sh", "/tmp/setup.sh")
	require.NoError(t, err)
	assert.Equal(t, "--preserve-env=DOCROOT,DB_PASS\n/home/alice/public_html|\n", stdout)
}

func TestRunAsTenantRefusesAnUnresolvedTenant(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	fakeSudo(t, `touch "`+marker+`"`)

	_, _, err := tenantcmd.RunAsTenant(context.Background(), tenantcmd.Tenant{}, tenantSpec(), "wp", "core", "update")
	require.Error(t, err)
	assert.NoFileExists(t, marker)
}

// sudo is the privilege drop; a credential would silently be ignored.
func TestRunAsTenantRefusesACredential(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	fakeSudo(t, `touch "`+marker+`"`)

	spec := tenantSpec()
	spec.Credential = &tenantcmd.Credential{UID: 1001, GID: 1001}
	_, _, err := tenantcmd.RunAsTenant(context.Background(), resolvedTenant(t, "alice"), spec, "wp", "core", "update")
	require.Error(t, err)
	assert.NoFileExists(t, marker)
}

// With a cgroup base the command must start inside the tenant's cgroup. A
// missing leaf, or one that is not a cgroup, leaves it without the tenant's
// limits, so nothing runs and nothing is left behind.
func TestRunAsTenantFailsClosedWithoutTheTenantCgroup(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, base string)
	}{
		{name: "missing tenant cgroup", setup: func(*testing.T, string) {}},
		{name: "tenant cgroup is not a cgroup", setup: func(t *testing.T, base string) {
			require.NoError(t, os.Mkdir(filepath.Join(base, "tenant-alice"), 0o755))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			tc.setup(t, base)
			marker := filepath.Join(t.TempDir(), "ran")
			fakeSudo(t, `touch "`+marker+`"`)
			tenant, err := tenantcmd.Resolver{CgroupBase: base}.Resolve(context.Background(), "alice")
			require.NoError(t, err)

			_, _, err = tenantcmd.RunAsTenant(context.Background(), tenant, tenantSpec(), "wp", "core", "update")
			require.Error(t, err)
			assert.NoFileExists(t, marker)
			entries, readErr := os.ReadDir(filepath.Join(base, "tenant-alice"))
			if readErr == nil {
				assert.Empty(t, entries, "no command cgroup may be left behind")
			}
		})
	}
}
