package nginx

import (
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// listenSet is the listen addresses of one server block, by port.
type listenSet struct {
	HTTP []string
	TLS  []string
}

// accountListens returns the listen addresses of an account's server block.
// Every block keeps the wildcard listen and adds the account's dedicated
// addresses; the account's default domain is default_server on them, so a
// request for the bare address reaches its site. nginx binds only the
// wildcard socket of a port and matches the address from it, so an address
// missing from the host cannot fail the configuration test. IPv6 also needs
// the [::] wildcard for that reason. defaultDomain "" never matches.
func accountListens(tenant *provisioner.TenantInfo, domain string) listenSet {
	set := listenSet{HTTP: []string{"80"}, TLS: []string{"443"}}
	a := tenant.Addresses
	suffix := ""
	if a != nil && domain != "" && strings.EqualFold(strings.TrimSuffix(domain, "."), a.DefaultDomain) {
		suffix = " default_server"
	}
	if ip, ok := a.IPv4(); ok {
		set.HTTP = append(set.HTTP, ip.String()+":80"+suffix)
		set.TLS = append(set.TLS, ip.String()+":443"+suffix)
	}
	if ip, ok := a.IPv6(); ok {
		set.HTTP = append(set.HTTP, "[::]:80", "["+ip.String()+"]:80"+suffix)
		set.TLS = append(set.TLS, "[::]:443", "["+ip.String()+"]:443"+suffix)
	}
	return set
}

// httpListen renders the plain HTTP listen lines of a server block.
func httpListen(addrs []string) string {
	lines := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		lines = append(lines, "    listen "+addr+";")
	}
	return strings.Join(lines, "\n")
}
