// Command phpanel-cgexec is a privileged trampoline that runs a tenant cron
// job inside that tenant's cgroup. It is invoked as ROOT by cron's root field
// (it is NOT setuid — packaging installs it mode 0755). For each job it:
//
//  1. parses and validates its arguments BEFORE taking any privileged action,
//  2. resolves the tenant account and refuses root or any id below the
//     tenant floor (UID_MIN/GID_MIN from /etc/login.defs),
//  3. places its own PID into the tenant's cgroup.procs and refuses to run
//     the job when that fails, so every job inherits the tenant's limits,
//  4. drops to the tenant's uid/gid and supplementary groups, verifying the
//     drop succeeded and aborting rather than ever exec'ing while privileged,
//  5. execs the command as the tenant.
//
// The sequence lives in cgexec.Run; this file only wires the real syscalls.
//
// Command contract (MUST match the cron renderer in the cron provisioner):
// the cron renderer SINGLE-QUOTES the whole tenant command, so cron's outer
// root shell delivers it to cgexec as exactly ONE argv element after "--".
// cgexec.Parse keeps Command = args[3:] (one element in normal operation);
// this program runs that element verbatim via `bash -c <req.Command[0]>`. Any
// tenant shell operators (>>, &&, |, ;, $(...), quotes) are therefore
// interpreted ONLY on this inner shell — which runs AFTER the privilege drop
// and inside the tenant cgroup — never on the outer root shell. cgexec does
// not re-quote or interpret the command beyond passing it to `bash -c`. The
// only tenant-influenced values that reach a root-privileged code path are the
// validated username and the validated cgroup path — never the opaque command
// string.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"

	"github.com/pidginhost/phpanel-server-agent/internal/cgexec"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// cgroupBase is the root of the agent's cgroup v2 hierarchy. Every tenant has
// a tenant-<username> subtree beneath it; Validate pins the PID-write target
// to exactly <cgroupBase>/tenant-<username>/cgroup.procs.
const cgroupBase = "/sys/fs/cgroup/phpanel"

func main() {
	req, err := cgexec.Parse(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "phpanel-cgexec:", err)
		os.Exit(cgexec.ExitInvalid)
	}
	if err := cgexec.Validate(req, cgroupBase); err != nil {
		fmt.Fprintln(os.Stderr, "phpanel-cgexec:", err)
		os.Exit(cgexec.ExitInvalid)
	}
	if err := cgexec.Run(req, osSystem{}, platform.CheckTenantIDs); err != nil {
		fmt.Fprintln(os.Stderr, "phpanel-cgexec:", err)
		code := cgexec.ExitInvalid
		var exitErr *cgexec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.Code
		}
		os.Exit(code)
	}
}

// osSystem is the real cgexec.System: the passwd database, cgroupfs, the
// credential syscalls, and execve.
type osSystem struct{}

func (osSystem) LookupAccount(username string) (cgexec.Account, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return cgexec.Account{}, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return cgexec.Account{}, fmt.Errorf("parsing uid: %w", err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return cgexec.Account{}, fmt.Errorf("parsing gid: %w", err)
	}
	groups, err := supplementaryGids(u)
	if err != nil {
		return cgexec.Account{}, fmt.Errorf("resolving supplementary groups: %w", err)
	}
	return cgexec.Account{UID: uid, GID: gid, Groups: groups}, nil
}

func (osSystem) Getpid() int { return os.Getpid() }

func (osSystem) Setgroups(gids []int) error { return syscall.Setgroups(gids) }
func (osSystem) Setgid(gid int) error       { return syscall.Setgid(gid) }
func (osSystem) Setuid(uid int) error       { return syscall.Setuid(uid) }
func (osSystem) Getuid() int                { return os.Getuid() }
func (osSystem) Getgid() int                { return os.Getgid() }

func (osSystem) Exec(command string) error {
	bash, err := exec.LookPath("bash")
	if err != nil {
		bash = "/bin/bash"
	}
	// #nosec G204 -- command is the tenant's cron command, delivered as one
	// argv element by the single-quoting cron renderer. The only
	// tenant-influenced inputs that reach root (username, cgroup path) are
	// validated by cgexec.Validate and never reach this exec, and Run has
	// already dropped to the tenant's unprivileged uid/gid and verified it,
	// so the command runs with no more authority than the tenant has.
	return syscall.Exec(bash, []string{bash, "-c", command}, os.Environ())
}

// supplementaryGids resolves the tenant's supplementary group memberships from
// the OS into the []int that syscall.Setgroups requires.
func supplementaryGids(u *user.User) ([]int, error) {
	groupIDs, err := u.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("looking up group ids for %q: %w", u.Username, err)
	}
	gids := make([]int, 0, len(groupIDs))
	for _, g := range groupIDs {
		gid, err := strconv.Atoi(g)
		if err != nil {
			return nil, fmt.Errorf("parsing supplementary gid %q: %w", g, err)
		}
		gids = append(gids, gid)
	}
	return gids, nil
}
