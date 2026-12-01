//go:build knotlive

package knot_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// CAA records against real knotd: every accepted spelling is served with
// the intended flags, tag and value bytes, a second sync of the same
// records leaves the zone alone, and removing them withdraws them.
func TestLiveCAARecords(t *testing.T) {
	topo := newLiveTopology(t)
	n := topo.pri
	n.apply(t, topo.primarySnapshot(false))
	topo.provisionZone(t)
	ctx := context.Background()
	www := provisioner.DNSRecord{Name: "www", Type: "A", Data: "192.0.2.80", TTL: 300}
	desired := []provisioner.DNSRecord{
		www,
		{Name: "@", Type: "CAA", Data: `0 issue letsencrypt.org`, TTL: 300},
		{Name: "@", Type: "CAA", Data: `00  issue  "sectigo.com"`, TTL: 300},
		{Name: "@", Type: "CAA", Data: `0 issuewild ";"`, TTL: 300},
		{Name: "@", Type: "CAA", Data: `128 iodef "mailto:security@cluster.example"`, TTL: 300},
		{Name: "pay", Type: "CAA", Data: `0 issue "ca.example.net; account=123  x"`, TTL: 300},
		{Name: "odd", Type: "CAA", Data: "0 ISSUE \"tab\tand \\\\ \\\"caf\\195\\169\\\" café\"", TTL: 300},
		{Name: "odd", Type: "CAA", Data: `0 issue x\"y`, TTL: 300},
	}
	require.NoError(t, n.p.SyncRecords(ctx, liveZone, desired), "knotd log:\n%s", n.log)

	served := func(owner string) []string {
		t.Helper()
		resp := query(t, n.ip, owner, dns.TypeCAA, "udp")
		if resp.Rcode == dns.RcodeNameError {
			return nil // the owner has no records left
		}
		require.Equal(t, dns.RcodeSuccess, resp.Rcode)
		var out []string
		for _, rr := range resp.Answer {
			caa, ok := rr.(*dns.CAA)
			require.True(t, ok, "%s", rr)
			// miekg/dns decodes the value to its raw bytes.
			out = append(out, strconv.Itoa(int(caa.Flag))+"|"+caa.Tag+"|"+caa.Value)
		}
		return out
	}
	assert.ElementsMatch(t, []string{
		`0|issue|letsencrypt.org`,
		`0|issue|sectigo.com`,
		`0|issuewild|;`,
		`128|iodef|mailto:security@cluster.example`,
	}, served(liveZone))
	assert.Equal(t, []string{`0|issue|ca.example.net; account=123  x`}, served("pay."+liveZone))
	assert.ElementsMatch(t, []string{
		"0|ISSUE|tab\tand \\ \"café\" café",
		`0|issue|x"y`,
	}, served("odd."+liveZone))

	before, _ := servedSerial(t, n.ip)
	require.NoError(t, n.p.SyncRecords(ctx, liveZone, desired), "knotd log:\n%s", n.log)
	after, _ := servedSerial(t, n.ip)
	assert.Equal(t, before, after, "a second sync of the same records must not change the zone")

	require.NoError(t, n.p.SyncRecords(ctx, liveZone, []provisioner.DNSRecord{www}), "knotd log:\n%s", n.log)
	assert.Empty(t, served(liveZone))
	assert.Empty(t, served("pay."+liveZone))
	assert.Empty(t, served("odd."+liveZone))
}
