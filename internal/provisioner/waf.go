package provisioner

import (
	"fmt"
	"strings"
)

// WAF modes for a domain's vhost. Off renders no ModSecurity
// directives; Detect runs the engine in DetectionOnly (log, never
// block) for rollout; On blocks.
const (
	WAFModeOff    = "off"
	WAFModeOn     = "on"
	WAFModeDetect = "detect"
)

// NormalizeWAFMode canonicalizes a per-domain WAF mode. Empty means
// off (the default). Anything outside the enum is an error — the value
// selects nginx config branches, so unknown input must never pass
// through silently.
func NormalizeWAFMode(mode string) (string, error) {
	normalized := strings.TrimSpace(mode)
	switch {
	case normalized == "", strings.EqualFold(normalized, WAFModeOff):
		return WAFModeOff, nil
	case strings.EqualFold(normalized, WAFModeOn):
		return WAFModeOn, nil
	case strings.EqualFold(normalized, WAFModeDetect):
		return WAFModeDetect, nil
	default:
		return "", fmt.Errorf("invalid WAF mode")
	}
}

// SubdomainWAFMode resolves a subdomain vhost's WAF mode. Subdomains
// carry no mode of their own; they follow their parent domain, found
// by the longest label-boundary suffix match of the subdomain FQDN
// against the tenant's domain names (the same rule MultiPHP uses for
// PHP versions). Without a parent the mode is off.
func SubdomainWAFMode(t *TenantInfo, subName string) (string, error) {
	if t == nil {
		return "", fmt.Errorf("resolve subdomain WAF mode: tenant is nil")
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
		return WAFModeOff, nil
	}
	return NormalizeWAFMode(t.Domains[best].WAFMode)
}

// TenantWantsWAF reports whether any of the tenant's domains enables
// the WAF (on or detect). The web provisioner uses it to decide
// whether the host must have the ModSecurity module before rendering.
func TenantWantsWAF(t *TenantInfo) (bool, error) {
	if t == nil {
		return false, fmt.Errorf("resolve tenant WAF demand: tenant is nil")
	}
	wantsWAF := false
	for i := range t.Domains {
		mode, err := NormalizeWAFMode(t.Domains[i].WAFMode)
		if err != nil {
			return false, fmt.Errorf("domain at index %d: %w", i, err)
		}
		if mode != WAFModeOff {
			wantsWAF = true
		}
	}
	return wantsWAF, nil
}
