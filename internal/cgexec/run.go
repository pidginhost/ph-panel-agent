package cgexec

import (
	"fmt"
	"strings"
)

// Exit codes phpanel-cgexec reports. They are part of what an operator sees
// in cron mail, so they stay stable.
const (
	// ExitInvalid is a request or account that must never run.
	ExitInvalid = 2
	// ExitPrivilegeDrop is a failed or unverified privilege drop.
	ExitPrivilegeDrop = 3
	// ExitCgroupAttach is a failure to enter the tenant cgroup. The job does
	// not run: outside the cgroup it would have none of the tenant's limits.
	ExitCgroupAttach = 4
	// ExitExec is a failure to exec the shell after the drop.
	ExitExec = 127
)

// ExitError carries the process exit code for a failed Run.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string { return e.Err.Error() }
func (e *ExitError) Unwrap() error { return e.Err }

func exitErr(code int, format string, args ...any) error {
	return &ExitError{Code: code, Err: fmt.Errorf(format, args...)}
}

// Account is the tenant account resolved from the passwd and group databases.
type Account struct {
	UID    int
	GID    int
	Groups []int
}

// System is the privileged surface Run drives. cmd/cgexec wires the real
// calls; tests substitute a recorder so the ordering and every refusal can be
// checked without root.
type System interface {
	LookupAccount(username string) (Account, error)
	Getpid() int
	AttachCgroup(procsPath string, pid int) error
	Setgroups(gids []int) error
	Setgid(gid int) error
	Setuid(uid int) error
	Getuid() int
	Getgid() int
	// Exec replaces the process with `bash -c command`. It returns only on
	// failure.
	Exec(command string) error
}

// Run executes a validated request: resolve the account, refuse a root or
// system identity, attach to the tenant cgroup (or fail), drop privileges in
// the only safe order (supplementary groups, gid, uid), verify the drop, and
// exec.
//
// checkIDs is the tenant floor (platform.CheckTenantIDs in production). The
// username alone does not make an account a tenant: the name is resolved
// through the host's passwd database, and a name that maps to root or to a
// service account must never become the identity a root cron line drops to.
func Run(req Request, sys System, checkIDs func(uid, gid int) error) error {
	account, err := sys.LookupAccount(req.Username)
	if err != nil {
		return exitErr(ExitInvalid, "user lookup: %w", err)
	}
	if err := checkIDs(account.UID, account.GID); err != nil {
		return exitErr(ExitInvalid, "refusing account %s: %w", req.Username, err)
	}

	for _, gid := range account.Groups {
		if err := checkIDs(account.UID, gid); err != nil {
			return exitErr(ExitInvalid, "refusing supplementary group for %s: %w", req.Username, err)
		}
	}

	// Place this process into the tenant cgroup before anything else runs.
	// Fail closed: a job outside the cgroup would run with none of the
	// tenant's CPU, memory, pids, or IO limits. The system stage creates the
	// cgroup for every tenant, so a missing one is a fault to surface.
	if err := sys.AttachCgroup(req.ProcsPath, sys.Getpid()); err != nil {
		return exitErr(ExitCgroupAttach, "cgroup attach: %w", err)
	}

	// Dropping the uid first would forfeit the privilege needed to drop the
	// groups. After the drop assert the real ids; never exec while root.
	if err := sys.Setgroups(account.Groups); err != nil {
		return exitErr(ExitPrivilegeDrop, "setgroups: %w", err)
	}
	if err := sys.Setgid(account.GID); err != nil {
		return exitErr(ExitPrivilegeDrop, "setgid: %w", err)
	}
	if err := sys.Setuid(account.UID); err != nil {
		return exitErr(ExitPrivilegeDrop, "setuid: %w", err)
	}
	if sys.Getuid() != account.UID || sys.Getgid() != account.GID {
		return exitErr(ExitPrivilegeDrop, "privilege drop verification failed")
	}

	// Per the package contract the renderer passes the whole tenant command
	// single-quoted, so cron's outer root shell delivers it as exactly one
	// argv element; it runs verbatim on the inner, post-drop, in-cgroup
	// shell. The join is a defensive fallback for a multi-element slice
	// (identity for one element) and matches cron's own SHELL semantics.
	shellCmd := strings.Join(req.Command, " ")
	if err := sys.Exec(shellCmd); err != nil {
		return exitErr(ExitExec, "exec: %w", err)
	}
	return nil
}
