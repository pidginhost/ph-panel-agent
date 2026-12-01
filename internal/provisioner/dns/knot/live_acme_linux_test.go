//go:build knotlive

package knot_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// The local DNS-01 solver against real knotd: an apex and a wildcard value
// are served together and removed one at a time, and aliased or delegated
// owners are refused before any record is written.
func TestLiveACMEChallengeValues(t *testing.T) {
	topo := newLiveTopology(t)
	n := topo.pri
	n.apply(t, topo.primarySnapshot(false))
	topo.provisionZone(t)
	ctx := context.Background()
	acme := solver.NewKnot(socketExec{n.liveKnot})
	owner := "_acme-challenge." + liveZone + "."

	served := func() []string {
		t.Helper()
		resp := query(t, n.ip, owner, dns.TypeTXT, "udp")
		require.True(t, resp.Authoritative)
		var out []string
		for _, rr := range resp.Answer {
			if txt, ok := rr.(*dns.TXT); ok {
				out = append(out, strings.Join(txt.Txt, ""))
			}
		}
		return out
	}

	require.NoError(t, acme.AddTXTRecord(ctx, owner, "apex-value"))
	require.NoError(t, acme.AddTXTRecord(ctx, owner, "wildcard-value"))
	assert.ElementsMatch(t, []string{"apex-value", "wildcard-value"}, served())
	// A panel edit during propagation takes the same zone transaction slot
	// but must leave both in-flight challenge values available to the CA.
	err := n.p.SyncRecords(ctx, liveZone, []provisioner.DNSRecord{
		{Name: "www", Type: "A", Data: "192.0.2.81", TTL: 300},
	})
	require.NoError(t, err)
	resp := query(t, n.ip, "www."+liveZone+".", dns.TypeA, "udp")
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "192.0.2.81", resp.Answer[0].(*dns.A).A.String())
	assert.ElementsMatch(t, []string{"apex-value", "wildcard-value"}, served())
	require.NoError(t, acme.RemoveTXTRecord(ctx, owner, "apex-value"))
	assert.Equal(t, []string{"wildcard-value"}, served(), "cleanup removes only its own value")
	require.NoError(t, acme.RemoveTXTRecord(ctx, owner, "wildcard-value"))
	assert.Empty(t, served())

	for _, args := range [][]string{
		{"zone-begin", liveZone + "."},
		{"zone-set", liveZone + ".", "_acme-challenge.alias." + liveZone + ".", "300", "CNAME", "target.example.net."},
		{"zone-set", liveZone + ".", "sub." + liveZone + ".", "300", "NS", "ns1.example.net."},
		{"zone-commit", liveZone + "."},
	} {
		out, err := n.run(ctx, args...)
		require.NoError(t, err, "%s", out)
	}
	for _, fqdn := range []string{"_acme-challenge.alias." + liveZone + ".", "_acme-challenge.sub." + liveZone + "."} {
		err := acme.AddTXTRecord(ctx, fqdn, "v")
		require.ErrorIs(t, err, solver.ErrUnsupportedLocalChallenge, fqdn)
	}
}

// A value a killed agent left behind is removed at the next start against
// real knotd; an operator's value at the same owner and a recorded value
// knotd no longer serves are left alone and forgotten.
func TestLiveACMERemovesLeftChallenges(t *testing.T) {
	topo := newLiveTopology(t)
	n := topo.pri
	n.apply(t, topo.primarySnapshot(false))
	topo.provisionZone(t)
	ctx := context.Background()
	owner := "_acme-challenge." + liveZone + "."
	st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	pending := solver.NewPendingChallenges(st)

	killed := solver.NewKnot(socketExec{n.liveKnot}).WithPendingChallenges(pending)
	require.NoError(t, killed.AddTXTRecord(ctx, owner, "left-behind"))
	require.NoError(t, solver.NewKnot(socketExec{n.liveKnot}).AddTXTRecord(ctx, owner, "operator"))
	require.NoError(t, pending.Add("_acme-challenge.gone."+liveZone+".", "never-served"))

	require.NoError(t, solver.NewKnot(socketExec{n.liveKnot}).WithPendingChallenges(pending).RemoveLeftChallenges(ctx))

	resp := query(t, n.ip, owner, dns.TypeTXT, "udp")
	var served []string
	for _, rr := range resp.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			served = append(served, strings.Join(txt.Txt, ""))
		}
	}
	assert.Equal(t, []string{"operator"}, served)
	left, err := pending.List()
	require.NoError(t, err)
	assert.Empty(t, left)
}
