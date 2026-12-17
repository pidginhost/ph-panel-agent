package platform

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostAddressesKeepsGlobalUnicastOnly(t *testing.T) {
	var addrs []net.Addr
	for _, c := range []string{"127.0.0.1/8", "fe80::1/64", "10.0.0.5/24", "203.0.113.5/24", "198.51.100.10/32", "2001:db8::10/128", "::1/128"} {
		ip, n, err := net.ParseCIDR(c)
		require.NoError(t, err)
		n.IP = ip
		addrs = append(addrs, n)
	}
	prev := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return addrs, nil }
	t.Cleanup(func() { interfaceAddrs = prev })
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("203.0.113.5"),
		netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8::10"),
	}, HostAddresses())
}
