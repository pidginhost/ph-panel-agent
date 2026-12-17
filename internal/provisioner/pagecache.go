package provisioner

import "strings"

// PageCacheZone is the nginx fastcgi_cache zone of a tenant. Usernames are
// validated to the nginx-safe alphabet before any vhost renders.
func PageCacheZone(username string) string {
	return "ph_" + username
}

// DomainPageCache reports whether nginx caches the domain's PHP pages: the
// panel turned it on for the domain, the plan gives the tenant cache space
// and the domain runs the PHP runtime rather than a static site.
func DomainPageCache(t *TenantInfo, d DomainInfo) bool {
	return t != nil && d.PageCache && d.StaticSite == nil &&
		t.Limits.PageCacheMaxBytes > 0 && t.Runtime.Runtime == PHPRuntimeName
}

// SubdomainPageCache follows the subdomain's parent domain, found by the
// longest label-boundary suffix match, as SubdomainWAFMode does.
func SubdomainPageCache(t *TenantInfo, subName string) bool {
	if t == nil {
		return false
	}
	i := parentDomainIndex(t, subName)
	return i >= 0 && DomainPageCache(t, t.Domains[i])
}

// TenantPageCache reports whether any vhost of the tenant uses its cache
// zone, which must then be declared.
func TenantPageCache(t *TenantInfo) bool {
	if t == nil {
		return false
	}
	for _, d := range t.Domains {
		if DomainPageCache(t, d) {
			return true
		}
	}
	return false
}

// parentDomainIndex returns the index of the tenant domain the subdomain
// FQDN belongs to, or -1.
func parentDomainIndex(t *TenantInfo, subName string) int {
	subNameFolded := canonicalDomainName(subName)
	best, bestLen := -1, 0
	for i := range t.Domains {
		name := canonicalDomainName(t.Domains[i].Name)
		if name == "" || !strings.HasSuffix(subNameFolded, "."+name) {
			continue
		}
		if len(name) > bestLen {
			best, bestLen = i, len(name)
		}
	}
	return best
}
