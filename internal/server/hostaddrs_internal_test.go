package server

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func fakeHostAddresses(t *testing.T, addrs ...string) {
	t.Helper()
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(a))
	}
	prev := hostAddresses
	hostAddresses = func() []netip.Addr { return out }
	t.Cleanup(func() { hostAddresses = prev })
}

func TestServerStatusReportsHostAddresses(t *testing.T) {
	fakeHostAddresses(t, "203.0.113.5", "2001:db8::10")
	resp, err := newHealthService(Info{}).ServerStatus(context.Background(), &agentv1.ServerStatusRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{"203.0.113.5", "2001:db8::10"}, resp.Addresses)
}

func TestDetectGlobalIPsSkipsDedicatedAddresses(t *testing.T) {
	host := []netip.Addr{
		netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("198.51.100.10"), // dedicated, listed first
		netip.MustParseAddr("203.0.113.5"),
		netip.MustParseAddr("2001:db8::10"), // dedicated
		netip.MustParseAddr("2001:db8::1"),
	}
	dedicated := map[netip.Addr]struct{}{
		netip.MustParseAddr("198.51.100.10"): {},
		netip.MustParseAddr("2001:db8::10"):  {},
	}
	v4, v6 := detectGlobalIPs(host, dedicated)
	assert.Equal(t, "203.0.113.5", v4)
	assert.Equal(t, "2001:db8::1", v6)

	v4, v6 = detectGlobalIPs(host, nil)
	assert.Equal(t, "198.51.100.10", v4)
	assert.Equal(t, "2001:db8::10", v6)
}

func TestGetMailDNSSkipsDedicatedAddresses(t *testing.T) {
	fakeHostAddresses(t, "198.51.100.10", "203.0.113.5")
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Addresses: &agentv1.TenantAddresses{Ips: []string{"198.51.100.10"}}},
	}}))
	resp, err := (&mailService{store: store}).GetMailDNS(context.Background(), &agentv1.GetMailDNSRequest{Domain: "example.com"})
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.5", resp.MailIpv4)
}
