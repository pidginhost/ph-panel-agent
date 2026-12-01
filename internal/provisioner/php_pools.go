package provisioner

import (
	"fmt"
	"strings"
)

// PHPRuntimeName is the runtime family that supports per-domain
// version overrides (MultiPHP). Other families run exactly one
// process per tenant and ignore Domain PHP overrides.
const PHPRuntimeName = "php"

const maxPHPVersionRefLen = 32

// ValidPHPVersionRef reports whether v is safe to embed in socket,
// file and fpm pool names. Version refs come from the runtime catalog,
// but they transit the panel as free-form strings, so everything that
// reaches the filesystem or an nginx config is character-class checked
// (same injection guard convention as the site controls).
func ValidPHPVersionRef(v string) bool {
	if v == "" || len(v) > maxPHPVersionRefLen {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

// EffectivePHPVersion returns the PHP version that serves a vhost carrying the
// given per-domain override. It is empty unless the tenant's runtime family is
// php. Invalid explicit overrides and invalid tenant defaults are errors: a
// desired-state reconciler must not silently serve a domain with a different
// PHP version than the one requested.
func EffectivePHPVersion(t *TenantInfo, override string) (string, error) {
	if t == nil {
		return "", fmt.Errorf("resolve PHP version: tenant is nil")
	}
	if t.Runtime.Runtime != PHPRuntimeName {
		return "", nil
	}
	if !ValidPHPVersionRef(t.Runtime.Version) {
		return "", fmt.Errorf("invalid tenant PHP version")
	}
	if override != "" {
		if !ValidPHPVersionRef(override) {
			return "", fmt.Errorf("invalid PHP version override")
		}
		return override, nil
	}
	return t.Runtime.Version, nil
}

// SubdomainPHPVersion resolves the PHP version for a subdomain vhost.
// The Subdomain proto carries no override; a subdomain follows its
// parent domain, found by the longest label-boundary suffix match of
// the subdomain FQDN against the tenant's domain names ("blog.a.com"
// matches domain "a.com" but "notacom.com" does not). Without a parent
// it falls back to the tenant default.
func SubdomainPHPVersion(t *TenantInfo, subName string) (string, error) {
	if t == nil {
		return "", fmt.Errorf("resolve subdomain PHP version: tenant is nil")
	}
	if t.Runtime.Runtime != PHPRuntimeName {
		return "", nil
	}
	subNameFolded := canonicalDomainName(subName)
	best := -1
	bestLen := 0
	for i := range t.Domains {
		name := canonicalDomainName(t.Domains[i].Name)
		if name == "" || !strings.HasSuffix(subNameFolded, "."+name) {
			continue
		}
		if len(name) > bestLen {
			best, bestLen = i, len(name)
		}
	}
	if best < 0 {
		return EffectivePHPVersion(t, "")
	}
	return EffectivePHPVersion(t, t.Domains[best].PHPVersion)
}

func canonicalDomainName(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// PHPPoolVersions returns the distinct PHP versions the tenant's
// vhosts resolve to, in first-use order over domains then subdomains.
// A tenant with no vhosts still gets its default pool so the runtime
// stays reachable the moment the first domain is attached (and so
// account-create behavior is unchanged). Non-php tenants have no
// pools.
func PHPPoolVersions(t *TenantInfo) ([]string, error) {
	if t == nil {
		return nil, fmt.Errorf("resolve PHP pool versions: tenant is nil")
	}
	if t.Runtime.Runtime != PHPRuntimeName {
		return nil, nil
	}
	var versions []string
	seen := make(map[string]bool)
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			versions = append(versions, v)
		}
	}
	for i := range t.Domains {
		version, err := EffectivePHPVersion(t, t.Domains[i].PHPVersion)
		if err != nil {
			return nil, fmt.Errorf("resolve PHP version for domain at index %d: %w", i, err)
		}
		add(version)
	}
	for i := range t.Subdomains {
		version, err := SubdomainPHPVersion(t, t.Subdomains[i].Name)
		if err != nil {
			return nil, fmt.Errorf("resolve PHP version for subdomain at index %d: %w", i, err)
		}
		add(version)
	}
	if len(versions) == 0 {
		version, err := EffectivePHPVersion(t, "")
		if err != nil {
			return nil, err
		}
		add(version)
	}
	return versions, nil
}

// PHPSocketName returns the socket file name for a tenant's pool of
// the given effective version, inside the tenant's socket directory (see
// TenantSocketPath). The default pool (effective == tenant version) keeps
// the historical "<username>.sock"; override pools get a version-suffixed
// name. The separator contains a dot, which is outside the platform's valid
// username alphabet, so an override socket name cannot collide with another
// tenant's "<username>.sock" or with a per-tenant socket directory name.
func PHPSocketName(username, tenantVersion, effective string) (string, error) {
	if !validPHPSocketUsername(username) {
		return "", fmt.Errorf("invalid tenant username")
	}
	if !ValidPHPVersionRef(tenantVersion) {
		return "", fmt.Errorf("invalid tenant PHP version")
	}
	if !ValidPHPVersionRef(effective) {
		return "", fmt.Errorf("invalid effective PHP version")
	}
	if effective == tenantVersion {
		return username + ".sock", nil
	}
	return username + ".php-" + effective + ".sock", nil
}

// validPHPSocketUsername mirrors the platform.ValidateAccountName charset.
// Keeping the socket-name sink self-contained makes the non-collision
// property above enforceable at its own boundary.
func validPHPSocketUsername(username string) bool {
	if username == "" || len(username) > 32 {
		return false
	}
	for i := range username {
		c := username[i]
		if i == 0 {
			if (c < 'a' || c > 'z') && c != '_' {
				return false
			}
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
