package tenantcmd

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

var testFloor = platform.TenantIDFloor{UID: 1000, GID: 1000}

// TestProcCredential pins what a database client runs as. A cPanel dump is
// authored end to end by whoever owned the source account, and both `psql` and
// the mariadb client act on meta-commands read from their input -- `\copy`,
// `\i` and `\!` for psql, `system` and `source` for mariadb -- so a client left
// running as root turns a hostile dump into node-wide code execution. A root
// agent that cannot name the account to drop to must refuse the command rather
// than run it privileged.
func TestProcCredential(t *testing.T) {
	tenant := &Credential{UID: 1001, GID: 1001}

	t.Run("root drops to the tenant", func(t *testing.T) {
		cred, err := procCredential(tenant, 0, testFloor.Check)
		require.NoError(t, err)
		require.NotNil(t, cred)
		require.Equal(t, uint32(1001), cred.Uid)
		require.Equal(t, uint32(1001), cred.Gid)
	})

	t.Run("root refuses a missing credential", func(t *testing.T) {
		_, err := procCredential(nil, 0, testFloor.Check)
		require.Error(t, err)
	})

	t.Run("root refuses root", func(t *testing.T) {
		_, err := procCredential(&Credential{UID: 0, GID: 0}, 0, testFloor.Check)
		require.Error(t, err)
	})

	t.Run("root refuses a half-resolved account", func(t *testing.T) {
		_, err := procCredential(&Credential{UID: 1001}, 0, testFloor.Check)
		require.Error(t, err)
	})

	t.Run("root refuses an out-of-range identity", func(t *testing.T) {
		// uint32 all-ones is the reserved Unix "no change" identity, and a
		// wider int would wrap into it or into another account. Built at
		// runtime so the literal does not overflow int on a 32-bit build.
		var reserved int64 = math.MaxUint32
		_, err := procCredential(&Credential{UID: int(reserved), GID: 1001}, 0, testFloor.Check)
		require.Error(t, err)
		_, err = procCredential(&Credential{UID: 1001, GID: int(reserved)}, 0, testFloor.Check)
		require.Error(t, err)
	})

	t.Run("root refuses a system account", func(t *testing.T) {
		// A resolved account below UID_MIN/GID_MIN belongs to a host
		// service (www-data reads every tenant's files; shadow reads
		// password hashes), so it is no safer a target than root.
		for _, ids := range [][2]int{{33, 1001}, {1001, 42}, {999, 1000}, {1000, 999}} {
			_, err := procCredential(&Credential{UID: ids[0], GID: ids[1]}, 0, testFloor.Check)
			require.Error(t, err, "uid=%d gid=%d", ids[0], ids[1])
		}
	})

	t.Run("a non-root agent has nothing to drop", func(t *testing.T) {
		cred, err := procCredential(tenant, 1001, testFloor.Check)
		require.NoError(t, err)
		require.Nil(t, cred)
	})

	t.Run("a non-root agent without a credential still runs", func(t *testing.T) {
		// A developer box runs the agent unprivileged and has no tenant
		// accounts; refusing there would make the whole database surface
		// untestable without changing what happens on a node.
		cred, err := procCredential(nil, 1001, testFloor.Check)
		require.NoError(t, err)
		require.Nil(t, cred)
	})
}
