package tenantcmd

import (
	"errors"
	"os/user"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLookupAccount pins how a root agent names the account a database client
// drops to. Every failure is an error rather than a nil credential: a nil
// credential is what an unprivileged agent returns, and a caller that received
// one under root would have nothing to drop to.
func TestLookupAccount(t *testing.T) {
	accounts := map[string]*user.User{
		"alice":  {Username: "alice", Uid: "1001", Gid: "1002"},
		"rooted": {Username: "rooted", Uid: "0", Gid: "1002"},
		"wheel":  {Username: "wheel", Uid: "1003", Gid: "0"},
		"broken": {Username: "broken", Uid: "not-a-number", Gid: "1004"},
	}
	lookup := func(name string) (*user.User, error) {
		if u, ok := accounts[name]; ok {
			return u, nil
		}
		return nil, user.UnknownUserError(name)
	}

	t.Run("root resolves the named account", func(t *testing.T) {
		cred, err := lookupAccount("alice", 0, lookup)
		require.NoError(t, err)
		require.Equal(t, &Credential{UID: 1001, GID: 1002}, cred)
	})

	for _, tc := range []struct {
		name    string
		account string
	}{
		{"empty name", ""},
		{"whitespace name", " \t "},
		{"unknown account", "mallory"},
		{"root uid", "rooted"},
		{"root gid", "wheel"},
		{"unparseable uid", "broken"},
	} {
		t.Run("root refuses "+tc.name, func(t *testing.T) {
			cred, err := lookupAccount(tc.account, 0, lookup)
			require.Error(t, err)
			require.Nil(t, cred)
		})
	}

	t.Run("a non-root agent has nothing to drop", func(t *testing.T) {
		cred, err := lookupAccount("mallory", 1001, func(string) (*user.User, error) {
			return nil, errors.New("lookup must not run for an unprivileged agent")
		})
		require.NoError(t, err)
		require.Nil(t, cred)
	})
}

func TestDatabaseEnvKeepsOnlyProcessBasicsAndTheOverride(t *testing.T) {
	t.Setenv("PHPANEL_BOOTSTRAP__TOKEN", "agent-only-token")
	t.Setenv("MYSQL_PWD", "agent-mysql-password")
	t.Setenv("PGPASSWORD", "agent-postgres-password")
	t.Setenv("PGSERVICE", "agent-admin")
	t.Setenv("HOME", "/root")
	t.Setenv("LANG", "C.UTF-8")

	env := DatabaseEnv("PGPASSWORD=tenant-password")
	// Never print env in a failed assertion: it may hold real operator
	// secrets if this regression returns.
	assert.True(t, slices.Contains(env, "PGPASSWORD=tenant-password"), "missing the tenant password")
	assert.True(t, slices.Contains(env, "LANG=C.UTF-8"), "missing LANG")
	for _, value := range env {
		key, _, _ := strings.Cut(value, "=")
		assert.Contains(t, []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "PGPASSWORD"}, key)
	}
	assert.False(t, slices.Contains(env, "PGPASSWORD=agent-postgres-password"), "the agent's own password leaked")
}
