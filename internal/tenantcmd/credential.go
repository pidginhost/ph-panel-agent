package tenantcmd

import (
	"fmt"
	"math"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Credential names the account a tenant subprocess runs as. It is the tenant's
// own uid and gid, so a command acting on tenant-authored input can reach no
// more than the tenant already can.
type Credential struct {
	UID       int
	GID       int
	cgroupDir string
}

// WithTenantCgroup keeps database clients under the same limits and listener
// protection as tenant runtimes. An empty base preserves development use.
func (c *Credential) WithTenantCgroup(base, username string) (*Credential, error) {
	if base == "" {
		return c, nil
	}
	if c == nil {
		return nil, fmt.Errorf("tenant cgroup requires a resolved account")
	}
	if err := platform.ValidateUsername(username); err != nil {
		return nil, fmt.Errorf("tenant cgroup account: %w", err)
	}
	bound := *c
	bound.cgroupDir = filepath.Join(base, provisioner.TenantCgroupName(username))
	return &bound, nil
}

// ProcessCredential is the credential a process started outside this
// package for tenant code runs with, given the agent's effective uid: the
// tenant's ids, checked against the host tenant floor, when the agent is
// root, and nil (run as the agent) otherwise. The rules are procCredential's.
func ProcessCredential(cred *Credential, euid int) (*syscall.Credential, error) {
	return procCredential(cred, euid, platform.CheckTenantIDs)
}

// procCredential decides what a tenant subprocess runs as. It takes the
// effective uid rather than reading it, so the decision is testable off a real
// node; on one, only the first branch ever runs.
//
// A privileged agent with no resolved account is an error, not a fallback. The
// commands this package launches include `psql` and the mariadb client, both of
// which act on meta-commands read from their input -- `\copy`, `\i` and `\!`
// for psql, `system` and `source` for mariadb -- and the input can be a dump
// authored by whoever owned a migrated cPanel account. Running one of those as
// root is node-wide code execution for a stranger.
//
// An unprivileged agent has nothing to drop and no right to assume another
// account, so it runs the command as itself. That is the developer box; on a
// node the agent is root.
//
// checkIDs is the tenant floor (platform.CheckTenantIDs in production): an
// account below UID_MIN/GID_MIN belongs to a host service, which is no safer
// a target than root.
func procCredential(cred *Credential, euid int, checkIDs func(uid, gid int) error) (*syscall.Credential, error) {
	if euid != 0 {
		return nil, nil
	}
	if cred == nil {
		return nil, fmt.Errorf("cannot run a tenant command as root without a resolved tenant account")
	}
	if cred.UID <= 0 || cred.GID <= 0 {
		return nil, fmt.Errorf("cannot run a tenant command as root without resolved tenant uid/gid")
	}
	// The syscall fields are uint32. A wider int wraps, and all-ones is the
	// reserved Unix "no change" identity, which would leave the command root.
	if int64(cred.UID) >= math.MaxUint32 || int64(cred.GID) >= math.MaxUint32 {
		return nil, fmt.Errorf("cannot run a tenant command with an out-of-range tenant uid/gid")
	}
	if err := checkIDs(cred.UID, cred.GID); err != nil {
		return nil, fmt.Errorf("cannot run a tenant command as a system account: %w", err)
	}
	return &syscall.Credential{
		Uid: uint32(cred.UID), // #nosec G115 -- checked above to be in [1, MaxUint32-1], so the conversion cannot wrap
		Gid: uint32(cred.GID), // #nosec G115 -- checked above to be in [1, MaxUint32-1], so the conversion cannot wrap
	}, nil
}
