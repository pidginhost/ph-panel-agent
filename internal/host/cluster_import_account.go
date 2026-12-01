package host

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"strconv"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// ensureClusterImportAccount creates the account a PostgreSQL cluster member
// runs a migrated dump's psql as. The dump is tenant-authored input to a
// client that acts on meta-commands, and a cluster member has no tenant
// account to drop to, so the client needs an unprivileged account of its own.
func ensureClusterImportAccount(ctx context.Context) error {
	return ensureUnprivilegedAccount(ctx, tenantcmd.ClusterImportAccount, platform.CheckTenantIDs, user.Lookup, runAccountCommand)
}

// ensureUnprivilegedAccount makes sure name exists as an unprivileged account
// with its own group, no home and no login shell, whose uid and gid clear the
// tenant id floor (checkIDs, platform.CheckTenantIDs in production).
//
// The account is created in the regular id range, like a tenant, not with
// useradd --system: tenantcmd refuses to run anything as an identity below
// the floor, because that range belongs to host services. This account is
// the agent's own and owns nothing, so it belongs above it. An existing or
// just-created account below the floor fails here, at bootstrap, rather than
// at the first import.
func ensureUnprivilegedAccount(ctx context.Context, name string, checkIDs func(uid, gid int) error, lookup func(string) (*user.User, error), run func(ctx context.Context, name string, args ...string) error) error {
	u, err := lookup(name)
	if err == nil {
		return checkAccountIDs(u, checkIDs)
	}
	var unknown user.UnknownUserError
	if !errors.As(err, &unknown) {
		return fmt.Errorf("look up account %s: %w", name, err)
	}
	addErr := run(ctx, "useradd",
		"--user-group", "--no-create-home",
		"--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin",
		name,
	)
	// Check what useradd made, and cover a concurrent bootstrap that
	// created it between the lookup and useradd.
	u, lookupErr := lookup(name)
	if lookupErr != nil {
		if addErr != nil {
			return fmt.Errorf("create account %s: %w", name, addErr)
		}
		return fmt.Errorf("look up created account %s: %w", name, lookupErr)
	}
	return checkAccountIDs(u, checkIDs)
}

func checkAccountIDs(u *user.User, checkIDs func(uid, gid int) error) error {
	uid, uidErr := strconv.Atoi(u.Uid)
	gid, gidErr := strconv.Atoi(u.Gid)
	if uidErr != nil || gidErr != nil {
		return fmt.Errorf("account %s has an unparseable uid or gid", u.Username)
	}
	if err := checkIDs(uid, gid); err != nil {
		return fmt.Errorf("account %s cannot run tenant commands: %w", u.Username, err)
	}
	return nil
}

func runAccountCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- fixed binary; the only variable argument is an agent constant
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, out)
	}
	return nil
}
