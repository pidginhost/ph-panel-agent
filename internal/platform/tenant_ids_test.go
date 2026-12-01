package platform_test

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func writeLoginDefs(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "login.defs")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func TestReadTenantIDFloor(t *testing.T) {
	t.Run("missing file uses the shadow-utils default", func(t *testing.T) {
		floor, err := platform.ReadTenantIDFloor(filepath.Join(t.TempDir(), "absent"))
		require.NoError(t, err)
		assert.Equal(t, platform.TenantIDFloor{UID: 1000, GID: 1000}, floor)
	})

	t.Run("reads UID_MIN and GID_MIN", func(t *testing.T) {
		path := writeLoginDefs(t, "# comment UID_MIN 1\n\nMAIL_DIR /var/mail\nUID_MIN\t\t\t 2000\nGID_MIN   3000\nSYS_UID_MIN 100\n")
		floor, err := platform.ReadTenantIDFloor(path)
		require.NoError(t, err)
		assert.Equal(t, platform.TenantIDFloor{UID: 2000, GID: 3000}, floor)
	})

	t.Run("unset keys keep the default", func(t *testing.T) {
		path := writeLoginDefs(t, "UID_MIN 1500\n")
		floor, err := platform.ReadTenantIDFloor(path)
		require.NoError(t, err)
		assert.Equal(t, platform.TenantIDFloor{UID: 1500, GID: 1000}, floor)
	})

	for _, body := range []string{
		"UID_MIN abc\n",
		"GID_MIN 0x3e8\n",
		"UID_MIN 0\n",
		"GID_MIN -5\n",
		"UID_MIN\n",
		"UID_MIN 4294967295\n",
	} {
		t.Run("rejects "+body, func(t *testing.T) {
			_, err := platform.ReadTenantIDFloor(writeLoginDefs(t, body))
			require.Error(t, err)
		})
	}

	t.Run("unreadable path fails closed", func(t *testing.T) {
		_, err := platform.ReadTenantIDFloor(t.TempDir())
		require.Error(t, err)
	})
}

func TestTenantIDFloorCheck(t *testing.T) {
	floor := platform.TenantIDFloor{UID: 1000, GID: 1000}
	// Built at runtime so the literal does not overflow int on a 32-bit build.
	var reserved int64 = math.MaxUint32

	for _, tc := range []struct {
		name     string
		uid, gid int
		ok       bool
	}{
		{name: "at the floor", uid: 1000, gid: 1000, ok: true},
		{name: "above the floor", uid: 61001, gid: 61001, ok: true},
		{name: "root uid", uid: 0, gid: 1000},
		{name: "root gid", uid: 1000, gid: 0},
		{name: "negative uid", uid: -1, gid: 1000},
		{name: "system uid", uid: 33, gid: 1000},
		{name: "system gid", uid: 1000, gid: 42},
		{name: "one below the uid floor", uid: 999, gid: 1000},
		{name: "one below the gid floor", uid: 1000, gid: 999},
		{name: "reserved uid", uid: int(reserved), gid: 1000},
		{name: "reserved gid", uid: 1000, gid: int(reserved)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := floor.Check(tc.uid, tc.gid)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

// The host floor is what production callers enforce; it must never admit root
// whatever /etc/login.defs says.
func TestCheckTenantIDsRefusesRoot(t *testing.T) {
	require.Error(t, platform.CheckTenantIDs(0, 0))
	floor, err := platform.HostTenantIDFloor()
	require.NoError(t, err)
	require.Error(t, platform.CheckTenantIDs(floor.UID-1, floor.GID))
	require.Error(t, platform.CheckTenantIDs(floor.UID, floor.GID-1))
	require.NoError(t, platform.CheckTenantIDs(floor.UID, floor.GID))
}
