package tenantcmd

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCredentialWithTenantCgroup(t *testing.T) {
	base := t.TempDir()
	for _, tc := range []struct {
		name, base, account string
		cred                *Credential
		wantError           bool
	}{
		{name: "tenant", base: base, account: "alice", cred: &Credential{UID: 1001, GID: 1001}},
		{name: "disabled"},
		{name: "missing identity", base: base, account: "alice", wantError: true},
		{name: "invalid account", base: base, account: "../alice", cred: &Credential{UID: 1001, GID: 1001}, wantError: true},
		{name: "reserved account", base: base, account: "root", cred: &Credential{UID: 1001, GID: 1001}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bound, err := tc.cred.WithTenantCgroup(tc.base, tc.account)
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.base == "" {
				assert.Equal(t, tc.cred, bound)
				return
			}
			assert.Equal(t, filepath.Join(base, "tenant-alice"), bound.cgroupDir)
			assert.Equal(t, tc.cred.UID, bound.UID)
			assert.Equal(t, tc.cred.GID, bound.GID)
			assert.Empty(t, tc.cred.cgroupDir, "binding must not mutate a shared credential")
		})
	}
}

func TestRunRefusesUnavailableTenantCgroup(t *testing.T) {
	cred := &Credential{UID: 1001, GID: 1001, cgroupDir: filepath.Join(t.TempDir(), "missing")}
	out, _, err := Run(context.Background(), Spec{Timeout: time.Second, Credential: cred}, "/bin/sh", "-c", "printf reached")
	require.Error(t, err)
	assert.Empty(t, out, "a database client must not start outside its tenant cgroup")
}
