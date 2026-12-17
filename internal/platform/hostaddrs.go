package platform

import (
	"net"
	"net/netip"
)

// interfaceAddrs is replaced in tests.
var interfaceAddrs = net.InterfaceAddrs

// HostAddresses returns the global unicast addresses on the host's
// interfaces, private ranges included: an operator may route a public
// address to a private one. An unreadable interface list yields none.
func HostAddresses() []netip.Addr {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if ip = ip.Unmap(); ok && ip.IsGlobalUnicast() {
			out = append(out, ip)
		}
	}
	return out
}
