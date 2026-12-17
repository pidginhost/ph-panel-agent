package systemd_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readAgentUnit(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("phpanel-agent.service")
	require.NoError(t, err)
	return string(data)
}

// writableUnderUnit reports whether the unit's filesystem sandboxing leaves
// path writable for the service, following systemd.exec(5): ReadWritePaths
// and LogsDirectory reopen paths below a read-only ProtectSystem or
// ProtectHome view.
func writableUnderUnit(unit, path string) bool {
	var protectSystem, protectHome string
	var readWrite, readOnly []string
	for line := range strings.SplitSeq(unit, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ProtectSystem":
			protectSystem = value
		case "ProtectHome":
			protectHome = value
		case "ReadWritePaths":
			readWrite = append(readWrite, strings.Fields(value)...)
		case "LogsDirectory":
			for _, dir := range strings.Fields(value) {
				readWrite = append(readWrite, "/var/log/"+dir)
			}
		case "ReadOnlyPaths", "InaccessiblePaths":
			readOnly = append(readOnly, strings.Fields(value)...)
		}
	}
	below := func(prefixes ...string) bool {
		for _, prefix := range prefixes {
			prefix = strings.TrimPrefix(prefix, "-")
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return true
			}
		}
		return false
	}
	if below(readWrite...) {
		return true
	}
	if below(readOnly...) {
		return false
	}
	switch protectSystem {
	case "strict":
		return below("/dev", "/proc", "/sys")
	case "full":
		if below("/usr", "/boot", "/efi", "/etc") {
			return false
		}
	case "yes", "true":
		if below("/usr", "/boot", "/efi") {
			return false
		}
	}
	switch protectHome {
	case "yes", "true", "read-only", "tmpfs":
		if below("/home", "/root", "/run/user") {
			return false
		}
	}
	return true
}

// The agent provisions the host as root. It, and the apt, dnf, useradd and
// service tools it runs, write these paths; a read-only view of any of them
// fails bootstrap or provisioning with EROFS.
func TestAgentUnitLeavesProvisioningPathsWritable(t *testing.T) {
	unit := readAgentUnit(t)
	for _, path := range []string{
		"/etc/sysctl.d",            // kernel link protection drop-in
		"/var/log/phpanel/domlogs", // tenant nginx logs
		"/etc/apt/sources.list.d",  // PHP, nsjail and PHPanel apt sources
		"/etc/apt/keyrings",        // their signing keys
		"/etc/yum.repos.d",         // Remi, EPEL, rspamd and nsjail repos
		"/usr/lib",                 // package payloads
		"/usr/local/bin/wp",        // wp-cli
		"/var/lib/dpkg",            // dpkg database
		"/var/cache/apt",           // apt archives
		"/var/lib/rpm",             // rpm database
		"/var/cache/dnf",           // dnf cache
		"/opt/remi",                // Remi PHP payloads
		"/etc/passwd",              // tenant accounts
		"/etc/nginx/sites-enabled", // vhosts
		"/etc/nginx/modsec",        // WAF tree
		"/etc/postfix",             // mail host config
		"/etc/dovecot/conf.d",      // mail host config
		"/etc/knot",                // DNS listen config
		"/var/lib/knot/confdb",     // DNS confdb
		"/etc/systemd/system",      // database cluster units
		"/var/mail/vhosts",         // mailboxes
		"/root/.gnupg",             // gpg home used to dearmor package keys
		"/etc/fstab",               // usrquota mount option
		"/home/alice",              // tenant homes
		"/etc/phpanel",             // agent config and identity
		"/var/lib/phpanel",         // state and binaries
		"/run/phpanel",             // tenant runtime sockets
		"/aquota.user",             // quota file at a filesystem root
	} {
		assert.True(t, writableUnderUnit(unit, path), "%s must be writable", path)
	}
}

func TestAgentUnitCreatesDomlogsTree(t *testing.T) {
	unit := readAgentUnit(t)
	assert.Contains(t, unit, "LogsDirectory=phpanel/domlogs\n", "systemd must create the root-owned log tree")
	assert.Contains(t, unit, "LogsDirectoryMode=0755\n")
}

// Tenant-uid children of the agent (file workers, tenant commands, database
// clients) must not list other users' processes. The root agent itself still
// sees every process.
func TestAgentUnitHidesOtherUsersProcesses(t *testing.T) {
	assert.Contains(t, readAgentUnit(t), "\nProtectProc=invisible\n")
}
