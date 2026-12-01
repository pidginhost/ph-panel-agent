//go:build linux

package tenantcmd_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

func TestRunCredentialCgroupLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, tc := range []struct {
		name, script string
		timeout      time.Duration
		wantError    bool
	}{
		{name: "descendants", script: "id -u; cat /proc/self/cgroup; setsid sleep 60 </dev/null >/dev/null 2>&1 &", timeout: 10 * time.Second},
		{name: "failed command", script: "id -u; cat /proc/self/cgroup; exit 1", timeout: 10 * time.Second, wantError: true},
		{name: "timeout", script: "id -u; cat /proc/self/cgroup; setsid sleep 60 </dev/null >/dev/null 2>&1 & wait", timeout: time.Second, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, leaf := liveTenantCgroup(t)
			cred, err := (&tenantcmd.Credential{UID: 1001, GID: 1001}).WithTenantCgroup(filepath.Dir(leaf), "alice")
			require.NoError(t, err)
			out, _, err := tenantcmd.Run(context.Background(), tenantcmd.Spec{Timeout: tc.timeout, Credential: cred}, "/bin/sh", "-c", tc.script)
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Contains(t, out, "1001\n")
			assert.Contains(t, out, "/"+filepath.Base(filepath.Dir(leaf))+"/tenant-alice/agent-cmd-")
			assert.Empty(t, childCgroups(t, leaf))
		})
	}
}
