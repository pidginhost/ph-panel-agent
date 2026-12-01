package runtime

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// TestDirectLauncherRefusesRootLaunchWithoutTenantAccount starts the direct
// launcher as a root agent with no usable tenant account. It must refuse
// before anything runs: without nsjail the launched binary is tenant code,
// and running it as root, or as a host service account, hands the tenant
// that account.
func TestDirectLauncherRefusesRootLaunchWithoutTenantAccount(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tenant *tenantcmd.Credential
	}{
		{"no account", nil},
		{"root ids", &tenantcmd.Credential{UID: 0, GID: 0}},
		{"web server uid", &tenantcmd.Credential{UID: 33, GID: 5001}},
		{"system gid", &tenantcmd.Credential{UID: 5001, GID: 42}},
		{"reserved uid", &tenantcmd.Credential{UID: math.MaxUint32, GID: 5001}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			l := &DirectLauncher{euid: func() int { return 0 }}
			_, err := l.Start(context.Background(), LaunchRequest{
				Command: []string{"/bin/sh", "-c", "touch " + marker},
				Dir:     t.TempDir(),
				Tenant:  tc.tenant,
			})
			require.Error(t, err)
			assert.NoFileExists(t, marker, "nothing may run when the launch is refused")
		})
	}
}

// TestDirectLauncherRunsTenantCodeAsTenant runs a process through the direct
// launcher as a root agent. It must run with the tenant's uid and gid, so a
// file the runtime opens in the tenant home (php-fpm's error_log, say) is
// opened as the tenant: a link planted there to a root-only file is refused
// by the kernel instead of appended to as root. Nor does it inherit the
// agent's environment: like the jail, it gets the runtime env and nothing
// else.
func TestDirectLauncherRunsTenantCodeAsTenant(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to drop to another uid; covered by the Linux root container")
	}
	base, err := os.MkdirTemp("", "direct-launcher-*")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	require.NoError(t, os.Chmod(base, 0o755))
	home := filepath.Join(base, "home")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "logs"), 0o755))
	require.NoError(t, os.Chown(home, 65534, 65534))
	require.NoError(t, os.Chown(filepath.Join(home, "logs"), 65534, 65534))
	secret := filepath.Join(base, "root-only")
	require.NoError(t, os.WriteFile(secret, []byte("root only\n"), 0o600))
	require.NoError(t, os.Symlink(secret, filepath.Join(home, "logs", "php-fpm.log")))
	t.Setenv("PHPANEL_AGENT_ONLY", "agent-secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	proc, err := NewDirectLauncher().Start(ctx, LaunchRequest{
		Command: []string{"/bin/sh", "-c", "/usr/bin/id -u > id.out; /usr/bin/id -g >> id.out; /usr/bin/id -G > groups.out; /usr/bin/env > env.out; echo pwned >> logs/php-fpm.log"},
		Env:     []string{"APP_MARKER=runtime"},
		Dir:     home,
		Tenant:  &tenantcmd.Credential{UID: 65534, GID: 65534},
	})
	require.NoError(t, err)
	require.Error(t, proc.Wait(), "the runtime must not write the root-only log target")
	require.NoError(t, ctx.Err(), "the process must exit without reaching the timeout")

	ids, err := os.ReadFile(filepath.Join(home, "id.out"))
	require.NoError(t, err)
	assert.Equal(t, []string{"65534", "65534"}, strings.Fields(string(ids)))
	groups, err := os.ReadFile(filepath.Join(home, "groups.out"))
	require.NoError(t, err)
	assert.Equal(t, []string{"65534"}, strings.Fields(string(groups)), "no agent supplementary group may reach the runtime")
	env, err := os.ReadFile(filepath.Join(home, "env.out"))
	require.NoError(t, err)
	assert.Contains(t, string(env), "APP_MARKER=runtime")
	assert.NotContains(t, string(env), "PHPANEL_AGENT_ONLY", "the agent's environment must not reach tenant code")
	body, err := os.ReadFile(secret)
	require.NoError(t, err)
	assert.Equal(t, "root only\n", string(body), "the root-only link target must not be written")

	// An absent definition env must still produce an empty environment,
	// rather than os/exec's nil-Env inheritance of the agent's secrets.
	proc, err = NewDirectLauncher().Start(ctx, LaunchRequest{
		Command: []string{"/bin/sh", "-c", "test -z \"${PHPANEL_AGENT_ONLY+x}\""},
		Dir:     home,
		Tenant:  &tenantcmd.Credential{UID: 65534, GID: 65534},
	})
	require.NoError(t, err)
	require.NoError(t, proc.Wait())
}

// TestDirectLauncherUnprivilegedAgentRunsAsItself keeps the developer path:
// an agent that is not root has nothing to drop and cannot assume the
// tenant, so the runtime runs as the agent.
func TestDirectLauncherUnprivilegedAgentRunsAsItself(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	l := &DirectLauncher{euid: func() int { return 1000 }}
	proc, err := l.Start(context.Background(), LaunchRequest{
		Command: []string{"/bin/sh", "-c", "touch " + marker},
		Dir:     t.TempDir(),
		Tenant:  &tenantcmd.Credential{UID: 5001, GID: 5001},
	})
	require.NoError(t, err)
	require.NoError(t, proc.Wait())
	assert.FileExists(t, marker)
}

// The skip guard keeps a running supervisor only for an identical launch. A
// direct launch that would now drop to another account is not identical: the
// running process still holds the old ids.
func TestLaunchRequestEqualComparesTenantAccount(t *testing.T) {
	base := LaunchRequest{Command: []string{"/usr/sbin/php-fpm"}, Dir: "/home/alice"}
	withAccount := func(uid, gid int) LaunchRequest {
		req := base
		req.Tenant = &tenantcmd.Credential{UID: uid, GID: gid}
		return req
	}
	assert.True(t, launchRequestEqual(base, base))
	assert.True(t, launchRequestEqual(withAccount(5001, 5001), withAccount(5001, 5001)))
	assert.False(t, launchRequestEqual(base, withAccount(5001, 5001)))
	assert.False(t, launchRequestEqual(withAccount(5001, 5001), base))
	assert.False(t, launchRequestEqual(withAccount(5001, 5001), withAccount(5002, 5001)))
	assert.False(t, launchRequestEqual(withAccount(5001, 5001), withAccount(5001, 5002)))
}
