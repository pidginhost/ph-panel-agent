package files

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

var testFloor = platform.TenantIDFloor{UID: 1000, GID: 1000}

// TestWorkerCredential pins the guarantee a cPanel migration depends on: a
// file worker started by a root agent always drops to the tenant's own
// uid/gid, and refuses to start at all when the tenant's uid could not be
// resolved. Without the refusal a migration extracts an account's document
// root as root, and the tenant's php-fpm then owns none of the site it is
// supposed to serve.
func TestWorkerCredential(t *testing.T) {
	tenant := &TenantInfo{HomeDir: "/home/bob", Username: "bob", UID: 1001, GID: 1001}
	unresolved := &TenantInfo{HomeDir: "/home/bob", Username: "bob"}

	t.Run("root drops to the tenant", func(t *testing.T) {
		cred, err := workerCredential(tenant, 0, "linux", testFloor.Check)
		require.NoError(t, err)
		require.NotNil(t, cred)
		require.Equal(t, uint32(1001), cred.Uid)
		require.Equal(t, uint32(1001), cred.Gid)
	})

	t.Run("root refuses an unresolved tenant", func(t *testing.T) {
		_, err := workerCredential(unresolved, 0, "linux", testFloor.Check)
		require.Error(t, err)
	})

	t.Run("root refuses a missing tenant", func(t *testing.T) {
		_, err := workerCredential(nil, 0, "linux", testFloor.Check)
		require.Error(t, err)
	})

	t.Run("a non-root agent has nothing to drop", func(t *testing.T) {
		cred, err := workerCredential(tenant, 1001, "linux", testFloor.Check)
		require.NoError(t, err)
		require.Nil(t, cred)
	})

	for _, tc := range []struct {
		name     string
		uid, gid int
		goos     string
	}{
		{"zero uid", 0, 1001, "linux"},
		{"negative uid", -1, 1001, "linux"},
		{"zero gid", 1001, 0, "linux"},
		{"negative gid", 1001, -1, "linux"},
		{"uid wraps to root", math.MaxUint32 + 1, 1001, "linux"},
		{"gid wraps to root", 1001, math.MaxUint32 + 1, "linux"},
		{"uid wraps to another tenant", math.MaxUint32 + 1002, 1001, "linux"},
		{"gid wraps to another tenant", 1001, math.MaxUint32 + 1002, "linux"},
		{"web server uid", 33, 1001, "linux"},
		{"shadow gid", 1001, 42, "linux"},
		{"uid one below the floor", 999, 1000, "linux"},
		{"gid one below the floor", 1000, 999, "linux"},
		{"reserved uid", math.MaxUint32, 1001, "linux"},
		{"reserved gid", 1001, math.MaxUint32, "linux"},
		{"unsupported privilege drop", 1001, 1001, "windows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := workerCredential(&TenantInfo{UID: tc.uid, GID: tc.gid}, 0, tc.goos, testFloor.Check)
			require.Error(t, err)
			assert.Nil(t, cred)
		})
	}
}
