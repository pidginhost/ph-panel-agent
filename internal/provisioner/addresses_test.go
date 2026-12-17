package provisioner

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTenantAddresses(t *testing.T) {
	a, err := ParseTenantAddresses([]string{"2001:db8::10", "198.51.100.10"}, "mx1.example.com", "example.com")
	require.NoError(t, err)
	v4, ok := a.IPv4()
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("198.51.100.10"), v4)
	v6, ok := a.IPv6()
	assert.True(t, ok)
	assert.Equal(t, netip.MustParseAddr("2001:db8::10"), v6)

	var none *TenantAddresses
	_, ok = none.IPv4()
	assert.False(t, ok)

	for _, bad := range [][]string{{"0.0.0.0"}, {"::"}, {"::ffff:198.51.100.10"}, {"fe80::1%eth0"}, {"224.0.0.1"}, {" 198.51.100.10"}} {
		_, err := ParseTenantAddresses(bad, "", "")
		assert.Error(t, err, bad)
	}
	_, err = ParseTenantAddresses(nil, "-bad.example.com", "")
	assert.Error(t, err)
	_, err = ParseTenantAddresses(nil, "localhost", "")
	assert.Error(t, err, "a HELO name needs a dot")
}

func TestDedicatedAddressNamesAreASCII(t *testing.T) {
	for _, name := range []string{"mx\u212a.example", "mx\u017f.example"} {
		_, err := ParseTenantAddresses([]string{"198.51.100.10"}, name, "")
		assert.Error(t, err)
	}
}
