package platform

import (
	"fmt"
	"regexp"
	"strings"
)

var validUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ClusterImportAccount is the account a PostgreSQL cluster member runs a
// migrated dump's psql as (see tenantcmd). Host bootstrap creates it on
// cluster members above the tenant id floor, and the import resolves it by
// name, so no tenant may hold the name.
const ClusterImportAccount = "phpanel-dbimport"

// VmailAccount is the legacy virtual-mail account (uid and gid 5000) host
// bootstrap creates on mail nodes to own /var/mail/vhosts.
const VmailAccount = "vmail"

// reservedAccountNames are account and group names that ship with the
// supported distributions or with the services this agent installs or
// integrates with. Tenant usernames come from panel admins and resellers, and
// the agent runs as root: a tenant named after one of these would have the
// agent lock, unlock, delete, run cron jobs as, or hand files to a host
// account, or would adopt a same-named privileged group as its primary group.
// This list is defense in depth; the uid/gid floor (TenantIDFloor) is the
// general rule, and it also covers accounts that are not listed here.
//
// It is the single list of reserved names. Keep it sorted; a test enforces it.
var reservedAccountNameList = []string{
	"adm", "amavis", "apache", "audio", "avahi",
	"backup", "bin", "bind",
	"cdrom", "chrony", "clamav", "clamupdate", "crontab", "csm",
	"daemon", "dbus", "dialout", "dip", "disk", "dnsmasq", "docker", "dovecot", "dovenull",
	"etcd",
	"fax", "floppy", "ftp",
	"games", "gnats",
	"halt", "haproxy", "httpd",
	"input", "irc",
	"keepalived", "kmem", "knot", "kvm",
	"list", "lp", "lxd",
	"mail", "man", "mariadb", "memcache", "memcached", "messagebus", "mysql",
	"named", "netdev", "news", "nginx", "nobody", "nogroup", "nsjail", "ntp",
	"opendkim", "operator",
	"patroni", "pgbouncer", ClusterImportAccount, "plugdev", "polkitd", "postdrop", "postfix", "postgres", "postsrsd", "proxy",
	"redis", "render", "root", "rpc", "rpcuser", "rspamd",
	"sasl", "sgx", "shadow", "shutdown", "spamd", "src", "ssh", "ssh_keys", "sshd",
	"ssl-cert", "staff", "statd", "sudo", "sync", "sys", "syslog",
	"tape", "tcpdump", "tss", "tty",
	"users", "utempter", "utmp", "uucp", "uuidd",
	"video", VmailAccount, "voice",
	"wheel", "www-data",
}

var reservedAccountNames = func() map[string]struct{} {
	set := make(map[string]struct{}, len(reservedAccountNameList))
	for _, name := range reservedAccountNameList {
		set[name] = struct{}{}
	}
	return set
}()

// reservedAccountPrefixes are namespaces distributions allocate system
// accounts from: systemd's own accounts and groups, and Debian's
// underscore-prefixed package accounts (_apt, _rspamd, _chrony, ...).
var reservedAccountPrefixes = []string{"systemd-", "_"}

// ValidateUsername checks a tenant username: the safe charset plus the
// reserved system names. Use it before creating, locking, unlocking,
// deleting, or acting as a tenant account.
func ValidateUsername(username string) error {
	if err := ValidateAccountName(username); err != nil {
		return err
	}
	if IsReservedAccountName(username) {
		return fmt.Errorf("invalid username %q: reserved for a system account", username)
	}
	return nil
}

// ValidateAccountName checks only that name is a syntactically safe Unix
// account name, usable in argv and as a single path component. Use it for
// accounts the agent does not own, such as the distribution's web server user,
// and for teardown that must still clean up agent-owned paths left by a tenant
// whose name is now reserved. Never use it to admit a name the agent will
// create or act as; that is ValidateUsername.
func ValidateAccountName(name string) error {
	if !validUsername.MatchString(name) {
		return fmt.Errorf("invalid username %q: must match [a-z_][a-z0-9_-]{0,31}", name)
	}
	return nil
}

// IsReservedAccountName reports whether name belongs to a host system account
// or group namespace and so can never be a tenant.
func IsReservedAccountName(name string) bool {
	if _, ok := reservedAccountNames[name]; ok {
		return true
	}
	for _, prefix := range reservedAccountPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
