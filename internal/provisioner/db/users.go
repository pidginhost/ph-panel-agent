package db

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

var supportedGrantPrivileges = map[string]struct{}{
	"ALL":    {},
	"SELECT": {},
	"INSERT": {},
	"UPDATE": {},
	"DELETE": {},
	"CREATE": {},
	"DROP":   {},
	"ALTER":  {},
	"INDEX":  {},
}

func validateDatabaseUser(family string, user provisioner.DatabaseUserInfo) error {
	if err := ValidateUserIdentifier(family, user.Username); err != nil {
		return err
	}
	for _, grant := range user.Grants {
		if err := ValidateIdentifier(family, grant.DatabaseName); err != nil {
			return err
		}
		if _, err := normalizedPrivileges(grant.Privileges); err != nil {
			return err
		}
	}
	return nil
}

func normalizedPrivileges(raw []string) ([]string, error) {
	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, item := range raw {
		privilege := strings.ToUpper(strings.TrimSpace(item))
		if privilege == "" {
			continue
		}
		if _, ok := supportedGrantPrivileges[privilege]; !ok {
			return nil, fmt.Errorf("unsupported database privilege %q", item)
		}
		if privilege == "ALL" {
			return []string{"ALL PRIVILEGES"}, nil
		}
		if _, ok := seen[privilege]; ok {
			continue
		}
		seen[privilege] = struct{}{}
		out = append(out, privilege)
	}
	sort.Strings(out)
	return out, nil
}

func databaseUserKey(user provisioner.DatabaseUserInfo) string {
	return user.Engine + ":" + user.Username
}

// grantsDiffer reports whether the desired grants differ from the state
// the orchestrator says the server already has. The reconciler supplies
// the current state as `previous` on every update pass, so an unchanged
// grant set is not drift. A user with no previous state is new, and its
// grants count as a change.
func grantsDiffer(previous *provisioner.DatabaseUserInfo, desired provisioner.DatabaseUserInfo) (bool, error) {
	if previous == nil {
		return true, nil
	}
	previousGrants, err := canonicalGrants(previous.Grants)
	if err != nil {
		return false, err
	}
	desiredGrants, err := canonicalGrants(desired.Grants)
	if err != nil {
		return false, err
	}
	if len(previousGrants) != len(desiredGrants) {
		return true, nil
	}
	for db, privileges := range desiredGrants {
		if previousGrants[db] != privileges {
			return true, nil
		}
	}
	return false, nil
}

// canonicalGrants folds a grant list into database -> normalised
// privilege string so ordering and casing cannot masquerade as drift.
func canonicalGrants(grants []provisioner.DatabaseGrantInfo) (map[string]string, error) {
	privilegesByDatabase := make(map[string][]string, len(grants))
	for _, grant := range grants {
		privilegesByDatabase[grant.DatabaseName] = append(privilegesByDatabase[grant.DatabaseName], grant.Privileges...)
	}
	out := make(map[string]string, len(privilegesByDatabase))
	for databaseName, rawPrivileges := range privilegesByDatabase {
		privileges, err := normalizedPrivileges(rawPrivileges)
		if err != nil {
			return nil, err
		}
		if len(privileges) == 0 {
			continue
		}
		out[databaseName] = strings.Join(privileges, ",")
	}
	return out, nil
}

// passwordRotated reports whether the panel asked for a different
// database password than the one already applied.
//
// The desired state keeps passwords in plaintext so database browsing
// and grants-only reconciliation survive an agent restart, so "the
// password is not a digest" says nothing about whether anything
// changed: it was true on every reconcile tick, which made a converged
// node report drift forever. The previous state is what the engine
// last applied, so a difference against it is a real rotation. An empty
// desired password means "do not rotate" and is never a change.
func passwordRotated(previous *provisioner.DatabaseInfo, desired string) bool {
	if desired == "" {
		return false
	}
	if previous == nil {
		return true
	}
	return previous.Password != desired
}

// userPasswordRotated is passwordRotated for a standalone database user.
func userPasswordRotated(previous *provisioner.DatabaseUserInfo, desired string) bool {
	if desired == "" {
		return false
	}
	if previous == nil {
		return true
	}
	return previous.Password != desired
}
