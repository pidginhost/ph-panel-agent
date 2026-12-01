package host

import (
	"context"
	"errors"
	"os/user"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

var testFloor = platform.TenantIDFloor{UID: 1000, GID: 1000}

// TestEnsureClusterImportAccount pins the account a PostgreSQL cluster member
// runs a migrated dump's psql as: an account of its own, with its own group,
// no home and no login shell, so the one client that has no tenant to drop to
// still never runs as root or as the postgres superuser's account. It sits in
// the regular id range: tenantcmd refuses any identity below the tenant id
// floor, which keeps tenant-facing commands off host service accounts.
func TestEnsureClusterImportAccount(t *testing.T) {
	t.Run("creates a missing account", func(t *testing.T) {
		var ran [][]string
		err := ensureUnprivilegedAccount(context.Background(), "phpanel-dbimport", testFloor.Check,
			func(name string) (*user.User, error) {
				if len(ran) == 0 {
					return nil, user.UnknownUserError(name)
				}
				return &user.User{Username: name, Uid: "1001", Gid: "1001"}, nil
			},
			func(_ context.Context, name string, args ...string) error {
				ran = append(ran, append([]string{name}, args...))
				return nil
			})
		require.NoError(t, err)
		assert.Equal(t, [][]string{{
			"useradd", "--user-group", "--no-create-home",
			"--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "phpanel-dbimport",
		}}, ran)
	})

	t.Run("keeps an existing unprivileged account", func(t *testing.T) {
		err := ensureUnprivilegedAccount(context.Background(), "phpanel-dbimport", testFloor.Check,
			func(name string) (*user.User, error) {
				return &user.User{Username: name, Uid: "1001", Gid: "1001"}, nil
			},
			func(context.Context, string, ...string) error {
				t.Fatal("an existing account must not be recreated")
				return nil
			})
		require.NoError(t, err)
	})

	for _, tc := range []struct{ name, uid, gid string }{
		{"root uid", "0", "1001"},
		{"root gid", "1001", "0"},
		{"system uid below the floor", "998", "1001"},
		{"system gid below the floor", "1001", "998"},
		{"unparseable uid", "x", "1001"},
	} {
		t.Run("refuses an existing account with "+tc.name, func(t *testing.T) {
			err := ensureUnprivilegedAccount(context.Background(), "phpanel-dbimport", testFloor.Check,
				func(name string) (*user.User, error) {
					return &user.User{Username: name, Uid: tc.uid, Gid: tc.gid}, nil
				},
				func(context.Context, string, ...string) error { return nil })
			require.Error(t, err)
		})
	}

	t.Run("surfaces a failed lookup", func(t *testing.T) {
		err := ensureUnprivilegedAccount(context.Background(), "phpanel-dbimport", testFloor.Check,
			func(string) (*user.User, error) { return nil, errors.New("nss unavailable") },
			func(context.Context, string, ...string) error {
				t.Fatal("an account must not be created when the lookup itself failed")
				return nil
			})
		require.ErrorContains(t, err, "nss unavailable")
	})

	t.Run("refuses a created account below the floor", func(t *testing.T) {
		created := false
		err := ensureUnprivilegedAccount(context.Background(), "phpanel-dbimport", testFloor.Check,
			func(name string) (*user.User, error) {
				if !created {
					return nil, user.UnknownUserError(name)
				}
				return &user.User{Username: name, Uid: "998", Gid: "998"}, nil
			},
			func(context.Context, string, ...string) error {
				created = true
				return nil
			})
		require.Error(t, err, "an account the import would be refused to run as must fail bootstrap, not the first import")
	})

	t.Run("surfaces a failed useradd", func(t *testing.T) {
		err := ensureUnprivilegedAccount(context.Background(), "phpanel-dbimport", testFloor.Check,
			func(name string) (*user.User, error) { return nil, user.UnknownUserError(name) },
			func(context.Context, string, ...string) error { return errors.New("exit status 1") })
		require.ErrorContains(t, err, "exit status 1")
	})
}
