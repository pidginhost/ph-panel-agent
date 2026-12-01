package tenantcmd

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ClusterImportAccount is the account a PostgreSQL cluster member runs a
// migrated dump's psql as. The leader runs the db-only profile, so the
// migrating tenant has no account there to drop to; this one exists only for
// that client. Host bootstrap creates it on cluster members above the tenant
// id floor, with its own group, no home and no login shell. It must never be
// the postgres account: that account reaches the server as its superuser
// over the local socket. The name is defined, and reserved for tenants, in
// platform.
const ClusterImportAccount = platform.ClusterImportAccount

// LookupAccount resolves the named system account into the Credential a
// command runs as. An unprivileged agent has nothing to drop and no right to
// assume another account, so it gets none back; that is the developer box, and
// on a node the agent is root.
//
// A root agent gets an error for every account it cannot use -- missing,
// unparseable, or root by uid or gid -- and never a nil credential, so a caller
// cannot fall through to a client running as root.
func LookupAccount(name string) (*Credential, error) {
	return lookupAccount(name, os.Geteuid(), user.Lookup)
}

func lookupAccount(name string, euid int, lookup func(string) (*user.User, error)) (*Credential, error) {
	if euid != 0 {
		return nil, nil
	}
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("cannot run a tenant command as root without a resolved account")
	}
	u, err := lookup(name)
	if err != nil {
		return nil, fmt.Errorf("resolve system account %q: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, fmt.Errorf("parse uid of system account %q: %w", name, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, fmt.Errorf("parse gid of system account %q: %w", name, err)
	}
	if uid <= 0 || gid <= 0 {
		return nil, fmt.Errorf("system account %q resolves to a privileged uid or gid", name)
	}
	return &Credential{UID: uid, GID: gid}, nil
}

// DatabaseEnv returns the environment a database client runs with: process
// basics plus overrides, which carry the current database password. A client
// and its meta-commands can read their entire environment even after the uid
// drop, so nothing else is inherited: not the agent's secrets, not another
// database's password, and not root's client configuration selectors such as
// PGSERVICE.
func DatabaseEnv(overrides ...string) []string {
	env := make([]string, 0, 5+len(overrides))
	for _, key := range []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return append(env, overrides...)
}
