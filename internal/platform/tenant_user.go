package platform

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const tenantUserGECOS = "PHPanel managed tenant"

// IsManagedTenantUser reports whether username carries the marker written by
// CreateUser and still has the expected home. It provides a recovery proof when
// useradd completed but persisting the tenant identity was interrupted.
func (d *DebianProvider) IsManagedTenantUser(ctx context.Context, username, homeDir string) (bool, error) {
	return isManagedTenantUser(ctx, d.exec, username, homeDir)
}

// IsManagedTenantUser is the RHEL-family equivalent of the Debian check.
func (r *RHELProvider) IsManagedTenantUser(ctx context.Context, username, homeDir string) (bool, error) {
	return isManagedTenantUser(ctx, r.exec, username, homeDir)
}

// TenantUserHomeMatches verifies the current passwd home independently of the
// marker, so identities persisted before the marker was introduced remain
// valid while stale rows for unrelated system accounts fail closed.
func (d *DebianProvider) TenantUserHomeMatches(ctx context.Context, username, homeDir string) (bool, error) {
	return tenantUserHomeMatches(ctx, d.exec, username, homeDir)
}

// TenantUserHomeMatches is the RHEL-family equivalent of the Debian check.
func (r *RHELProvider) TenantUserHomeMatches(ctx context.Context, username, homeDir string) (bool, error) {
	return tenantUserHomeMatches(ctx, r.exec, username, homeDir)
}

func isManagedTenantUser(ctx context.Context, exec Executor, username, homeDir string) (bool, error) {
	record, found, err := lookupTenantUser(ctx, exec, username, homeDir)
	if err != nil || !found {
		return false, err
	}
	return record.gecos == tenantUserGECOS && filepath.Clean(record.homeDir) == filepath.Clean(homeDir), nil
}

func tenantUserHomeMatches(ctx context.Context, exec Executor, username, homeDir string) (bool, error) {
	record, found, err := lookupTenantUser(ctx, exec, username, homeDir)
	if err != nil || !found {
		return false, err
	}
	return filepath.Clean(record.homeDir) == filepath.Clean(homeDir), nil
}

type tenantUserRecord struct {
	gecos   string
	homeDir string
}

func lookupTenantUser(ctx context.Context, exec Executor, username, homeDir string) (tenantUserRecord, bool, error) {
	if err := ValidateUsername(username); err != nil {
		return tenantUserRecord{}, false, err
	}
	if !filepath.IsAbs(homeDir) {
		return tenantUserRecord{}, false, fmt.Errorf("managed tenant user %s: home must be absolute", username)
	}
	res, err := exec.Run(ctx, "getent", "passwd", username)
	if err != nil {
		return tenantUserRecord{}, false, fmt.Errorf("getent passwd %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return tenantUserRecord{}, false, nil
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.SplitN(line, ":", 7)
		if len(fields) != 7 || fields[0] != username {
			continue
		}
		return tenantUserRecord{gecos: fields[4], homeDir: fields[5]}, true, nil
	}
	return tenantUserRecord{}, false, nil
}

// deleteTenantUser removes the account with userdel -r, then its private
// group when that survives: userdel keeps a group that still has members,
// and the web server user is a member of every tenant group. Only a group
// with the account's own name and primary gid is removed.
func deleteTenantUser(ctx context.Context, exec Executor, username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	gid, hasGID, err := lookupPrimaryGID(ctx, exec, username)
	if err != nil {
		return err
	}
	if !hasGID {
		return nil
	}
	if err := checkTenantGroupID(gid); err != nil {
		return err
	}
	res, err := exec.Run(ctx, "userdel", "-r", username)
	if err != nil {
		return fmt.Errorf("userdel %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("userdel %s: exit %d: %s", username, res.ExitCode, res.Stderr)
	}
	return deleteTenantGroup(ctx, exec, username, gid)
}

// DeleteTenantGroup retries private-group cleanup using a verified persisted
// GID after the account itself has been deleted. A changed group is left alone.
func (d *DebianProvider) DeleteTenantGroup(ctx context.Context, username string, gid int) error {
	return deleteTenantGroup(ctx, d.exec, username, gid)
}

// DeleteTenantGroup is the RHEL-family equivalent of the Debian cleanup.
func (r *RHELProvider) DeleteTenantGroup(ctx context.Context, username string, gid int) error {
	return deleteTenantGroup(ctx, r.exec, username, gid)
}

func deleteTenantGroup(ctx context.Context, exec Executor, username string, gid int) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if err := checkTenantGroupID(gid); err != nil {
		return err
	}
	groupGID, found, err := lookupGroupGID(ctx, exec, username)
	if err != nil {
		return err
	}
	if !found || groupGID != gid {
		return nil
	}
	res, err := exec.Run(ctx, "groupdel", username)
	if err != nil {
		return fmt.Errorf("groupdel %s: %w", username, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("groupdel %s: exit %d: %s", username, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return nil
}

func checkTenantGroupID(gid int) error {
	floor, err := HostTenantIDFloor()
	if err != nil {
		return fmt.Errorf("load tenant id floor: %w", err)
	}
	return checkTenantID("gid", gid, floor.GID)
}

// lookupPrimaryGID returns the primary gid of username, or false when
// getent has no such account.
func lookupPrimaryGID(ctx context.Context, exec Executor, username string) (int, bool, error) {
	res, err := exec.Run(ctx, "getent", "passwd", username)
	if err != nil {
		return 0, false, fmt.Errorf("getent passwd %s: %w", username, err)
	}
	if res.ExitCode == 2 {
		return 0, false, nil
	}
	if res.ExitCode != 0 {
		return 0, false, fmt.Errorf("getent passwd %s: exit %d: %s", username, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.SplitN(line, ":", 7)
		if len(fields) != 7 || fields[0] != username {
			continue
		}
		gid, err := strconv.Atoi(fields[3])
		if err != nil {
			return 0, false, fmt.Errorf("getent passwd %s: gid %q is not a number", username, fields[3])
		}
		return gid, true, nil
	}
	return 0, false, fmt.Errorf("getent passwd %s: no entry for the account in its output", username)
}

// tenantUseraddIDArgs builds the identity flags for useradd and refuses explicit
// ids inside the system range. uid/gid <= 0 means "let useradd allocate", which
// it does from UID_MIN/GID_MIN upwards with -U for a new group. With no explicit
// gid, an existing same-named group (left behind by an earlier tenant) is
// adopted as the primary group, but only when its gid clears the tenant
// floor: a same-named group below GID_MIN belongs to the host (shadow, disk,
// staff, sudo, ...) and adopting it would give every tenant process that
// group's privileges.
func tenantUseraddIDArgs(ctx context.Context, exec Executor, username string, uid, gid int) ([]string, error) {
	floor, err := HostTenantIDFloor()
	if err != nil {
		return nil, fmt.Errorf("create user %s: load tenant id floor: %w", username, err)
	}
	// /etc/default/useradd may set GROUPS to privileged supplementary
	// groups. Tenants must never inherit them, even with an explicit gid.
	args := []string{"-G", ""}
	if uid > 0 {
		if err := checkTenantID("uid", uid, floor.UID); err != nil {
			return nil, fmt.Errorf("create user %s: %w", username, err)
		}
		args = append(args, "-u", strconv.Itoa(uid))
	}
	if gid > 0 {
		if err := checkTenantID("gid", gid, floor.GID); err != nil {
			return nil, fmt.Errorf("create user %s: %w", username, err)
		}
		return append(args, "-g", strconv.Itoa(gid)), nil
	}
	groupGID, found, err := lookupGroupGID(ctx, exec, username)
	if err != nil {
		return nil, fmt.Errorf("create user %s: %w", username, err)
	}
	if !found {
		// Without -U, USERGROUPS_ENAB=no adopts the default GROUP, which
		// may be below GID_MIN. Always allocate a private tenant group.
		return append(args, "-U"), nil
	}
	if err := checkTenantID("gid", groupGID, floor.GID); err != nil {
		return nil, fmt.Errorf("create user %s: existing group %s: %w", username, username, err)
	}
	// Without -N, useradd would fail exit 9 ("group already exists") and
	// abort the whole CREATE; -N skips the auto-group and -g pins the new
	// account to the existing tenant-range group.
	return append(args, "-N", "-g", username), nil
}

// lookupGroupGID resolves a group's gid through getent, so NSS-provided groups
// are seen the same way useradd sees them. getent exits 2 when the key is not
// found; any other failure is an error rather than "absent", because treating
// an unreadable group database as empty would skip the gid check.
func lookupGroupGID(ctx context.Context, exec Executor, name string) (int, bool, error) {
	res, err := exec.Run(ctx, "getent", "group", name)
	if err != nil {
		return 0, false, fmt.Errorf("getent group %s: %w", name, err)
	}
	if res.ExitCode == 2 {
		return 0, false, nil
	}
	if res.ExitCode != 0 {
		return 0, false, fmt.Errorf("getent group %s: exit %d: %s", name, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.SplitN(line, ":", 4)
		if len(fields) < 3 || fields[0] != name {
			continue
		}
		gid, err := strconv.Atoi(fields[2])
		if err != nil {
			return 0, false, fmt.Errorf("getent group %s: gid %q is not a number", name, fields[2])
		}
		return gid, true, nil
	}
	return 0, false, fmt.Errorf("getent group %s: no entry for the group in its output", name)
}

// validateTenantGroup checks the actual named group before granting nginx
// access. Its GID need not match the tenant user's primary GID.
func validateTenantGroup(ctx context.Context, exec Executor, name string) error {
	if err := ValidateUsername(name); err != nil {
		return err
	}
	gid, found, err := lookupGroupGID(ctx, exec, name)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("tenant group %s does not exist", name)
	}
	floor, err := HostTenantIDFloor()
	if err != nil {
		return fmt.Errorf("load tenant id floor: %w", err)
	}
	return checkTenantID("gid", gid, floor.GID)
}
