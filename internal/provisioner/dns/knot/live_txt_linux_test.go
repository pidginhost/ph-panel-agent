//go:build knotlive

package knot_test

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// TXT records against real knotd: plain text and zone file text are both
// served with the intended strings, a second sync leaves the zone alone, an
// SPF record an older agent wrote split into words is repaired, and
// removing the records withdraws them.
func TestLiveTXTRecords(t *testing.T) {
	topo := newLiveTopology(t)
	n := topo.pri
	n.apply(t, topo.primarySnapshot(false))
	topo.provisionZone(t)
	ctx := context.Background()

	// An older agent passed plain text to zone-set unquoted, which Knot
	// reads as one string per word.
	for _, args := range [][]string{
		{"zone-begin", liveZone + "."},
		{"zone-set", liveZone + ".", liveZone + ".", "300", "TXT", "v=spf1 a mx -all"},
		{"zone-commit", liveZone + "."},
	} {
		out, err := n.run(ctx, args...)
		require.NoError(t, err, "%v: %s", args, out)
	}

	// served returns each TXT record at owner with its strings quoted the
	// way miekg/dns escapes them ('"', '\' and \DDD), joined by a space.
	served := func(owner string) []string {
		t.Helper()
		resp := query(t, n.ip, owner, dns.TypeTXT, "udp")
		if resp.Rcode == dns.RcodeNameError {
			return nil // the owner has no records left
		}
		require.Equal(t, dns.RcodeSuccess, resp.Rcode)
		var out []string
		for _, rr := range resp.Answer {
			txt, ok := rr.(*dns.TXT)
			require.True(t, ok, "%s", rr)
			out = append(out, `"`+strings.Join(txt.Txt, `" "`)+`"`)
		}
		return out
	}
	require.Equal(t, []string{`"v=spf1" "a" "mx" "-all"`}, served(liveZone), "the split SPF the repair starts from")

	long := strings.Repeat("a", 255) + strings.Repeat("b", 45)
	www := provisioner.DNSRecord{Name: "www", Type: "A", Data: "192.0.2.80", TTL: 300}
	desired := []provisioner.DNSRecord{
		www,
		{Name: "@", Type: "TXT", Data: `v=spf1 a mx -all`, TTL: 300},
		{Name: "_dmarc", Type: "TXT", Data: `v=DMARC1; p=none; rua=mailto:x@cluster.example`, TTL: 300},
		{Name: "plain", Type: "TXT", Data: "say \"hi\" (\\) café\ttab", TTL: 300},
		{Name: "plain", Type: "TXT", Data: long, TTL: 300},
		{Name: "_mta-sts", Type: "TXT", Data: `"v=STSv1; id=1"`, TTL: 300},
		{Name: "blanks", Type: "TXT", Data: "  edge spaces  ", TTL: 300},
		{Name: "quoted", Type: "TXT", Data: `"` + long + `"`, TTL: 300},
		{Name: "chunked", Type: "TXT", Data: `"` + long[:255] + `" "` + long[255:] + `"`, TTL: 300},
		{Name: "zonefile", Type: "TXT", Data: `"a  b"   bare x\"y \059 ""`, TTL: 300},
	}
	require.NoError(t, n.p.SyncRecords(ctx, liveZone, desired), "knotd log:\n%s", n.log)

	readback, err := n.run(ctx, "zone-read", liveZone+".")
	require.NoError(t, err)
	split := `"` + long[:255] + `" "` + long[255:] + `"`
	for owner, want := range map[string]string{"blanks": `"  edge spaces  "`, "quoted": split, "chunked": split} {
		fqdn := owner + "." + liveZone
		assert.Contains(t, string(readback), fqdn+". 300 TXT "+want)
		assert.Equal(t, []string{want}, served(fqdn))
	}

	assert.Equal(t, []string{`"v=spf1 a mx -all"`}, served(liveZone))
	assert.Equal(t, []string{`"v=DMARC1; p=none; rua=mailto:x@cluster.example"`}, served("_dmarc."+liveZone))
	assert.ElementsMatch(t, []string{
		`"say \"hi\" (\\) caf\195\169\009tab"`,
		`"` + long[:255] + `" "` + long[255:] + `"`,
	}, served("plain."+liveZone))
	assert.Equal(t, []string{`"v=STSv1; id=1"`}, served("_mta-sts."+liveZone))
	assert.Equal(t, []string{`"a  b" "bare" "x\"y" ";" ""`}, served("zonefile."+liveZone))

	before, _ := servedSerial(t, n.ip)
	require.NoError(t, n.p.SyncRecords(ctx, liveZone, desired), "knotd log:\n%s", n.log)
	after, _ := servedSerial(t, n.ip)
	assert.Equal(t, before, after, "a second sync of the same records must not change the zone")

	require.NoError(t, n.p.SyncRecords(ctx, liveZone, []provisioner.DNSRecord{www}), "knotd log:\n%s", n.log)
	for _, owner := range []string{liveZone, "_dmarc." + liveZone, "plain." + liveZone, "_mta-sts." + liveZone, "blanks." + liveZone, "quoted." + liveZone, "chunked." + liveZone, "zonefile." + liveZone} {
		assert.Empty(t, served(owner), owner)
	}
}
