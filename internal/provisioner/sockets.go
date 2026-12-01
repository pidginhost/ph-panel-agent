package provisioner

import (
	"fmt"
	"path/filepath"
)

// TenantSocketDir returns the directory that holds one tenant's runtime
// sockets, <socketDir>/<username>. The runtime provisioner owns its lifecycle:
// the directory belongs to the tenant with mode 0750, so only that tenant can
// create entries in it while the web server (a member of every tenant group)
// can still traverse it. The shared socketDir stays root-owned and is never
// mounted into a tenant jail, so no tenant can bind another tenant's socket
// name, even while that name is free during a restart.
func TenantSocketDir(socketDir, username string) (string, error) {
	if !filepath.IsAbs(socketDir) || filepath.Clean(socketDir) != socketDir || socketDir == string(filepath.Separator) {
		return "", fmt.Errorf("socket dir %q must be a clean absolute path below the filesystem root", socketDir)
	}
	if !validPHPSocketUsername(username) {
		return "", fmt.Errorf("invalid tenant username")
	}
	return filepath.Join(socketDir, username), nil
}

// TenantSocketPath returns the unix socket a tenant's runtime pool listens on
// and nginx proxies to. effective is the pool's PHP version as resolved by
// EffectivePHPVersion or SubdomainPHPVersion; it is empty for runtimes that
// run a single process per tenant, which listen on <username>.sock. The
// runtime and web provisioners must both resolve sockets here so the pool
// listener and the vhost backend can never disagree.
func TenantSocketPath(socketDir string, t *TenantInfo, effective string) (string, error) {
	if t == nil {
		return "", fmt.Errorf("resolve tenant socket: tenant is nil")
	}
	dir, err := TenantSocketDir(socketDir, t.Username)
	if err != nil {
		return "", err
	}
	name := t.Username + ".sock"
	if effective != "" {
		name, err = PHPSocketName(t.Username, t.Runtime.Version, effective)
		if err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, name), nil
}

// LegacyTenantSocketGlobs returns glob patterns for a tenant's socket names in
// the shared socket directory, where every pool listened before sockets moved
// into TenantSocketDir. File names did not change, so a legacy name maps to
// the same name inside the tenant's directory. The runtime provisioner turns
// these names into compatibility links and removes them on teardown. They
// survive nginx reloads because old workers can still use the previous paths.
func LegacyTenantSocketGlobs(socketDir, username string) ([]string, error) {
	if _, err := TenantSocketDir(socketDir, username); err != nil {
		return nil, err
	}
	return []string{
		filepath.Join(socketDir, username+".sock"),
		filepath.Join(socketDir, username+".php-*.sock"),
	}, nil
}
