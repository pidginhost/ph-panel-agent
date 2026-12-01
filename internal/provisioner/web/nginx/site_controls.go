package nginx

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// hotlinkData is the rendered form of a domain's referer gate.
type hotlinkData struct {
	// ExtAlternation is the regex body for the protected extensions,
	// e.g. "gif|jpg|png" — sorted, lowercased, deduplicated.
	ExtAlternation    string
	AllowedHosts      []string
	AllowEmptyReferer bool
	// RedirectURL is empty for a 403, or an absolute http(s) URL.
	RedirectURL string
}

// ipRuleData is one rendered nginx allow/deny directive.
type ipRuleData struct {
	Action string // "allow" or "deny"
	CIDR   string
}

// executableHotlinkExtensions must never be turned into a hotlink regex
// location: a `location ~* \.php$` block would shadow the FastCGI
// handler and serve source as text.
var executableHotlinkExtensions = map[string]struct{}{
	"php": {}, "phtml": {}, "php3": {}, "php4": {}, "php5": {}, "php7": {}, "php8": {},
	"phar": {}, "cgi": {}, "pl": {}, "py": {}, "rb": {}, "sh": {}, "lua": {},
	"asp": {}, "aspx": {}, "jsp": {}, "exe": {},
}

// prepareHotlink validates and normalizes a domain's hotlink protection.
// It returns (nil, nil) when there is nothing to render (disabled or no
// protected extensions).
func prepareHotlink(hp *provisioner.HotlinkProtectionInfo) (*hotlinkData, error) {
	if hp == nil || !hp.Enabled {
		return nil, nil
	}
	exts := make([]string, 0, len(hp.ProtectedExtensions))
	seen := make(map[string]struct{}, len(hp.ProtectedExtensions))
	for _, raw := range hp.ProtectedExtensions {
		ext := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(raw, ".")))
		if ext == "" {
			continue
		}
		if !isAlnum(ext) {
			return nil, fmt.Errorf("hotlink extension %q must be alphanumeric", raw)
		}
		if _, bad := executableHotlinkExtensions[ext]; bad {
			return nil, fmt.Errorf("hotlink extension %q is executable and cannot be protected", ext)
		}
		if _, dup := seen[ext]; dup {
			continue
		}
		seen[ext] = struct{}{}
		exts = append(exts, ext)
	}
	if len(exts) == 0 {
		return nil, nil
	}
	sort.Strings(exts)

	hosts := make([]string, 0, len(hp.AllowedHosts))
	hostSeen := make(map[string]struct{}, len(hp.AllowedHosts))
	for _, raw := range hp.AllowedHosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" {
			continue
		}
		if err := validateRefererHost(host); err != nil {
			return nil, err
		}
		if _, dup := hostSeen[host]; dup {
			continue
		}
		hostSeen[host] = struct{}{}
		hosts = append(hosts, host)
	}

	redirect := strings.TrimSpace(hp.RedirectURL)
	if redirect != "" {
		if err := validateRedirectTarget(redirect); err != nil {
			return nil, fmt.Errorf("hotlink redirect_url: %w", err)
		}
	}

	return &hotlinkData{
		ExtAlternation:    strings.Join(exts, "|"),
		AllowedHosts:      hosts,
		AllowEmptyReferer: hp.AllowEmptyReferer,
		RedirectURL:       redirect,
	}, nil
}

// validateRefererHost rejects anything that is not a bare hostname so it
// cannot break out of the valid_referers directive.
func validateRefererHost(host string) error {
	if strings.ContainsAny(host, " \t\r\n;{}$\\/'\"") {
		return fmt.Errorf("hotlink allowed host %q contains an unsafe character", host)
	}
	if strings.Contains(host, "*") {
		if strings.Count(host, "*") != 1 {
			return fmt.Errorf("hotlink allowed host %q has an invalid wildcard", host)
		}
		switch {
		case strings.HasPrefix(host, "*."):
			return validateDNSHostname(host[2:])
		case strings.HasSuffix(host, ".*"):
			return validateDNSHostname(strings.TrimSuffix(host, ".*"))
		default:
			return fmt.Errorf("hotlink allowed host %q has an invalid wildcard", host)
		}
	}
	return validateDNSHostname(host)
}

// prepareIPRules validates and normalizes a domain's IP access rules,
// preserving order (nginx applies the first matching rule).
func prepareIPRules(in []provisioner.IPAccessRuleInfo) ([]ipRuleData, error) {
	out := make([]ipRuleData, 0, len(in))
	for _, r := range in {
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action != "allow" && action != "deny" {
			return nil, fmt.Errorf("ip access rule action %q must be allow or deny", r.Action)
		}
		cidr := strings.TrimSpace(r.CIDR)
		if err := validateIPOrCIDR(cidr); err != nil {
			return nil, err
		}
		out = append(out, ipRuleData{Action: action, CIDR: cidr})
	}
	return out, nil
}

// validateIPOrCIDR accepts a bare IPv4/IPv6 address or a CIDR block and
// rejects everything else (the rendered value lands verbatim in nginx,
// so this is also an injection guard).
func validateIPOrCIDR(value string) error {
	if value == "" {
		return fmt.Errorf("ip access rule address is required")
	}
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err != nil {
			return fmt.Errorf("ip access rule %q is not a valid CIDR: %w", value, err)
		}
		return nil
	}
	if net.ParseIP(value) == nil {
		return fmt.Errorf("ip access rule %q is not a valid IP address", value)
	}
	return nil
}

// prepareDirectoryIndexRules validates per-directory autoindex overrides
// and renders them as plain-prefix locations. Each path is normalized and
// confined to the document root (reusing the protected-directory path
// guards); the ACME challenge and internal error-page paths are rejected so
// neither is shadowed. A rule at or below a protected directory is rejected
// too: a plain-prefix location there would out-rank the protected dir's ^~
// auth and let the subtree be browsed unauthenticated. Output is sorted for
// stable config rendering.
func prepareDirectoryIndexRules(docRoot string, in []provisioner.DirectoryIndexRuleInfo, protected []protectedDirectoryData) ([]directoryIndexRuleData, error) {
	protectedPrefixes := make([]string, 0, len(protected))
	for _, pd := range protected {
		p := pd.LocationPath
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		protectedPrefixes = append(protectedPrefixes, p)
	}

	out := make([]directoryIndexRuleData, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, rule := range in {
		var autoindex string
		switch strings.ToLower(strings.TrimSpace(rule.Mode)) {
		case "enabled":
			autoindex = "on"
		case "disabled":
			autoindex = "off"
		default:
			return nil, fmt.Errorf("directory index rule mode %q must be enabled or disabled", rule.Mode)
		}
		location, err := normalizeProtectedLocation(rule.Path)
		if err != nil {
			return nil, fmt.Errorf("directory index rule %q: %w", rule.Path, err)
		}
		if location == "/" {
			return nil, fmt.Errorf("directory index rule path must be a subdirectory, not %q", rule.Path)
		}
		if err := validateProtectedDirectoryPath(docRoot, location); err != nil {
			return nil, fmt.Errorf("directory index rule %s: %w", location, err)
		}
		prefix := location
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		if strings.HasPrefix(prefix, "/.well-known/acme-challenge/") {
			return nil, fmt.Errorf("directory index rule must not cover ACME challenges")
		}
		if strings.HasPrefix(prefix, "/__phpanel_errors/") {
			return nil, fmt.Errorf("directory index rule must not cover the reserved error-pages path")
		}
		for _, pp := range protectedPrefixes {
			if strings.HasPrefix(prefix, pp) {
				return nil, fmt.Errorf("directory index rule %s overlaps protected directory %s", prefix, pp)
			}
		}
		if _, dup := seen[prefix]; dup {
			return nil, fmt.Errorf("duplicate directory index rule for %s", prefix)
		}
		seen[prefix] = struct{}{}
		out = append(out, directoryIndexRuleData{
			PrefixPath: prefix,
			Autoindex:  autoindex,
			Enabled:    autoindex == "on",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PrefixPath < out[j].PrefixPath })
	return out, nil
}

// normalizeDirectoryIndexMode validates the whole-site autoindex mode.
func normalizeDirectoryIndexMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "default":
		return "default", nil
	case "enabled":
		return "enabled", nil
	case "disabled":
		return "disabled", nil
	default:
		return "", fmt.Errorf("invalid directory index mode %q", mode)
	}
}

func isAlnum(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		isLower := r >= 'a' && r <= 'z'
		isDigit := r >= '0' && r <= '9'
		if !isLower && !isDigit {
			return false
		}
	}
	return true
}

func validateDNSHostname(host string) error {
	if host == "" {
		return fmt.Errorf("hotlink allowed host is required")
	}
	if len(host) > 253 {
		return fmt.Errorf("hotlink allowed host %q is too long", host)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return fmt.Errorf("hotlink allowed host %q is not a valid hostname", host)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return fmt.Errorf("hotlink allowed host %q is not a valid hostname", host)
		}
		if len(label) > 63 {
			return fmt.Errorf("hotlink allowed host %q has a label longer than 63 characters", host)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("hotlink allowed host %q is not a valid hostname", host)
		}
		for _, r := range label {
			isLetter := r >= 'a' && r <= 'z'
			isDigit := r >= '0' && r <= '9'
			if !isLetter && !isDigit && r != '-' {
				return fmt.Errorf("hotlink allowed host %q is not a valid hostname", host)
			}
		}
	}
	return nil
}
