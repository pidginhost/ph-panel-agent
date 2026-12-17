package provisioner

import (
	"fmt"
	"net/netip"
	"regexp"
)

// TenantAddresses are an account's dedicated IPs, at most one per family.
// HELOName is the name outbound mail from them announces (the PTR name);
// DefaultDomain answers requests for a bare address.
type TenantAddresses struct {
	IPs           []netip.Addr
	HELOName      string
	DefaultDomain string
}

// IPv4 returns the dedicated IPv4 address, if any.
func (a *TenantAddresses) IPv4() (netip.Addr, bool) { return a.family(true) }

// IPv6 returns the dedicated IPv6 address, if any.
func (a *TenantAddresses) IPv6() (netip.Addr, bool) { return a.family(false) }

func (a *TenantAddresses) family(v4 bool) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	for _, ip := range a.IPs {
		if ip.Is4() == v4 {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

var dnsName = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// ParseTenantAddresses validates the panel's dedicated address list. Each
// address must be a canonical global unicast IP; a family may appear once,
// since Postfix binds one source address per family. Names end up in nginx
// and master.cf, so they must be plain DNS names.
func ParseTenantAddresses(ips []string, heloName, defaultDomain string) (*TenantAddresses, error) {
	out := &TenantAddresses{HELOName: heloName, DefaultDomain: defaultDomain}
	var v4, v6 bool
	for _, raw := range ips {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != raw || !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("dedicated address %q is not a global unicast IP", raw)
		}
		seen := &v6
		if ip.Is4() {
			seen = &v4
		}
		if *seen {
			return nil, fmt.Errorf("more than one dedicated address of the family of %s", raw)
		}
		*seen = true
		out.IPs = append(out.IPs, ip)
	}
	for _, name := range []string{heloName, defaultDomain} {
		if name != "" && !IsDNSName(name) {
			return nil, fmt.Errorf("dedicated address name %q is not a DNS name", name)
		}
	}
	return out, nil
}

// IsDNSName reports whether name is a dotted DNS name of letters, digits
// and inner hyphens, without a trailing dot.
func IsDNSName(name string) bool {
	return len(name) <= 253 && dnsName.MatchString(name)
}
