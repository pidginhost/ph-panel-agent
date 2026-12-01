package tenantcmd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Tenant is a tenant account the agent runs a command as. Only
// Resolver.Resolve makes one and RunAsTenant refuses any other, so every
// command run as a tenant has passed the same checks: the name is not a
// reserved system account and, on a node, it resolves to ids at or above the
// tenant floor.
type Tenant struct {
	username string
	uid, gid int
	// cgroupDir is the tenant's cgroup leaf; empty when the agent does not
	// manage tenant cgroups.
	cgroupDir string
}

// Username is the tenant's Linux account name.
func (t Tenant) Username() string { return t.username }

// UID is the account's uid, zero when the resolver had no platform.
func (t Tenant) UID() int { return t.uid }

// GID is the account's primary gid, zero when the resolver had no platform.
func (t Tenant) GID() int { return t.gid }

// IDLookup resolves an account name to its ids. platform.Platform satisfies
// it.
type IDLookup interface {
	LookupUserIDs(ctx context.Context, username string) (uid, gid int, err error)
}

// Resolver resolves the tenant account a command runs as.
type Resolver struct {
	// Lookup resolves the account's ids. Nil, on a development box with no
	// platform, skips the lookup and leaves the ids zero; the name checks
	// still apply.
	Lookup IDLookup
	// CgroupBase is the agent's cgroup v2 root. When set, every command
	// runs in a cgroup of its own below the tenant's leaf there. Empty
	// leaves commands in the agent's cgroup, for hosts where the agent does
	// not manage tenant cgroups.
	CgroupBase string
}

// Resolve checks username and resolves its account. A reserved name, an
// account that does not resolve, and ids below the tenant floor are all
// refused.
func (r Resolver) Resolve(ctx context.Context, username string) (Tenant, error) {
	if err := platform.ValidateUsername(username); err != nil {
		return Tenant{}, err
	}
	tenant := Tenant{username: username}
	if r.CgroupBase != "" {
		tenant.cgroupDir = filepath.Join(r.CgroupBase, provisioner.TenantCgroupName(username))
	}
	if r.Lookup == nil {
		return tenant, nil
	}
	uid, gid, err := r.Lookup.LookupUserIDs(ctx, username)
	if err != nil {
		return Tenant{}, fmt.Errorf("resolve tenant account: %w", err)
	}
	if err := platform.CheckTenantIDs(uid, gid); err != nil {
		return Tenant{}, fmt.Errorf("tenant account %s: %w", username, err)
	}
	tenant.uid, tenant.gid = uid, gid
	return tenant, nil
}

// RunAsTenant runs command with args as tenant through `sudo -u`, which gives
// the command the account's login environment; wp-cli, git and app setup
// scripts need it. spec.Env, when set, replaces the environment sudo starts
// with, and sudo keeps each variable in it for the command. spec.Credential
// must be nil: sudo is the privilege drop.
//
// When the tenant has a cgroup, sudo starts in a new cgroup below it, so the
// tenant's CPU, memory and pids limits cover the command and everything it
// starts. A timeout or cancellation kills that cgroup as well as sudo's
// process group, and anything still in it when the command ends is killed,
// so a process that called setsid cannot outlive the command.
func RunAsTenant(ctx context.Context, tenant Tenant, spec Spec, command string, args ...string) (stdout, stderr string, err error) {
	if tenant.username == "" {
		return "", "", errors.New("cannot run a tenant command without a resolved tenant account")
	}
	if spec.Credential != nil {
		return "", "", errors.New("a tenant command run through sudo takes no credential")
	}

	cmdCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "sudo", sudoArgs(tenant, spec.Env, command, args)...) // #nosec G204 -- callers pass fixed agent-chosen commands and validated args; the account comes from Resolve
	if spec.Env != nil {
		cmd.Env = spec.Env
	}
	cmd.Stdin = spec.Stdin
	cgroup, err := placeInCgroup(cmd, tenant.cgroupDir)
	if err != nil {
		return "", "", err
	}
	if cgroup == nil {
		return runCommand(cmdCtx, cancel, spec.Timeout, cmd, "sudo", spec.Stdout, spec.StdoutLimit, spec.StderrLimit, nil)
	}
	stdout, stderr, err = runCommand(cmdCtx, cancel, spec.Timeout, cmd, "sudo", spec.Stdout, spec.StdoutLimit, spec.StderrLimit, cgroup.kill)
	if cleanupErr := cgroup.release(); cleanupErr != nil {
		return stdout, stderr, errors.Join(err, cleanupErr)
	}
	return stdout, stderr, err
}

// sudoArgs builds sudo's arguments. Only variable names go on the command
// line; their values stay in the process environment.
func sudoArgs(tenant Tenant, env []string, command string, args []string) []string {
	argv := make([]string, 0, 5+len(args))
	if len(env) > 0 {
		names := make([]string, 0, len(env))
		for _, kv := range env {
			if name, _, ok := strings.Cut(kv, "="); ok && name != "" {
				names = append(names, name)
			}
		}
		argv = append(argv, "--preserve-env="+strings.Join(names, ","))
	}
	argv = append(argv, "-u", tenant.username, "--", command)
	return append(argv, args...)
}
