package platform_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

func TestValidateUsername(t *testing.T) {
	for _, tc := range []struct {
		name     string
		username string
		ok       bool
	}{
		{name: "tenant", username: "alice", ok: true},
		{name: "tenant with digits and separators", username: "shop-01_eu", ok: true},
		{name: "empty", username: ""},
		{name: "uppercase", username: "Alice"},
		{name: "leading digit", username: "1alice"},
		{name: "path separator", username: "../root"},
		{name: "too long", username: "a2345678901234567890123456789012x"},
		{name: "root", username: "root"},
		{name: "daemon", username: "daemon"},
		{name: "bin", username: "bin"},
		{name: "sys", username: "sys"},
		{name: "sync", username: "sync"},
		{name: "nobody", username: "nobody"},
		{name: "nogroup", username: "nogroup"},
		{name: "web server user on debian", username: "www-data"},
		{name: "web server user on rhel", username: "nginx"},
		{name: "apache", username: "apache"},
		{name: "mysql", username: "mysql"},
		{name: "mariadb", username: "mariadb"},
		{name: "postgres", username: "postgres"},
		{name: "dovecot", username: "dovecot"},
		{name: "dovenull", username: "dovenull"},
		{name: "postfix", username: "postfix"},
		{name: "postsrsd", username: "postsrsd"},
		{name: "mail spool owner", username: "vmail"},
		{name: "postgresql cluster import account", username: platform.ClusterImportAccount},
		{name: "near the cluster import account", username: platform.ClusterImportAccount + "x", ok: true},
		{name: "redis", username: "redis"},
		{name: "rspamd", username: "rspamd"},
		{name: "debian rspamd", username: "_rspamd"},
		{name: "underscore system namespace", username: "_apt"},
		{name: "knot", username: "knot"},
		{name: "messagebus", username: "messagebus"},
		{name: "sshd", username: "sshd"},
		{name: "systemd account", username: "systemd-network"},
		{name: "systemd journal group", username: "systemd-journal"},
		{name: "shadow group", username: "shadow"},
		{name: "disk group", username: "disk"},
		{name: "sudo group", username: "sudo"},
		{name: "wheel group", username: "wheel"},
		{name: "staff group", username: "staff"},
		{name: "docker group", username: "docker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := platform.ValidateUsername(tc.username)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
		})
	}
}

// ValidateAccountName is the charset-only check for accounts the agent does
// not own (the distro web server user) and for teardown of names that are now
// reserved. It must never admit a name that is unsafe in a path or argv.
func TestValidateAccountName(t *testing.T) {
	for _, name := range []string{"alice", "www-data", "nginx", "root", "_rspamd", "systemd-network"} {
		assert.NoError(t, platform.ValidateAccountName(name), name)
	}
	for _, name := range []string{"", "Alice", "../root", "a b", "a/b", "1abc", "a2345678901234567890123456789012x"} {
		assert.Error(t, platform.ValidateAccountName(name), name)
	}
}
