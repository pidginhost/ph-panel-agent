//go:build knotlive

package knot_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// lostBeginExec delivers begin (zone-begin or conf-begin) to knotd, then
// reports the caller's cancellation: a knotc call killed after knotd opened
// the transaction.
type lostBeginExec struct {
	socketExec
	begin  string
	cancel context.CancelFunc
}

func (e lostBeginExec) Run(ctx context.Context, command string, args ...string) (platform.CmdResult, error) {
	if command != "knotc" || args[0] != e.begin {
		return e.socketExec.Run(ctx, command, args...)
	}
	// Run the real executor, including its signal-to-exit-code conversion.
	// The wrapper waits for Knot to accept begin, then dies before returning
	// a successful response to the caller.
	shellArgs := append([]string{"-c", `"$@" || exit "$?"; kill -KILL "$$"`, "lost-knotc", command, "-s", e.k.socket}, args...)
	res, err := platform.NewRealExecutor().Run(ctx, "sh", shellArgs...)
	if err != nil || res.ExitCode != -1 {
		return res, err
	}
	e.cancel()
	return res, nil
}

// Real knotd: a canceled zone or configuration begin leaves no transaction,
// a stale one on a tenant zone is recovered by the next sync, the next
// configuration change and the startup sweep, and an operator zone's
// transaction is left alone.
func TestLiveZoneTransactionRecovery(t *testing.T) {
	requireKnotBinaries(t)
	n := newClusterNode(t, priID, "127.0.0.11")
	ctx := context.Background()
	const operatorZone = "operator.example"
	for _, z := range []string{liveZone, operatorZone} {
		_, err := n.p.CreateZone(ctx, z)
		require.NoError(t, err, "knotd log:\n%s", n.log)
	}
	open := func(zone string) bool {
		t.Helper()
		out, err := n.run(ctx, "zone-status", zone+".")
		require.NoError(t, err, "%s", out)
		return strings.Contains(string(out), "transaction: open")
	}
	record := func(ip string) []provisioner.DNSRecord {
		return []provisioner.DNSRecord{{Name: "www", Type: "A", Data: ip, TTL: 300}}
	}

	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	err := knot.NewProvisioner(lostBeginExec{socketExec{n.liveKnot}, "zone-begin", cancel}).SyncRecords(callCtx, liveZone, record("192.0.2.80"))
	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, open(liveZone), "a canceled begin must not leave the transaction open")
	out, err := n.run(ctx, "conf-begin")
	require.NoError(t, err, "configuration changes must not stall: %s", out)
	out, err = n.run(ctx, "conf-abort")
	require.NoError(t, err, "%s", out)

	p := knot.NewProvisioner(socketExec{n.liveKnot}).WithTenantZones(func(z string) (bool, error) {
		return slices.Contains([]string{liveZone}, z), nil
	})
	for _, z := range []string{liveZone, operatorZone} {
		out, err := n.run(ctx, "zone-begin", z+".")
		require.NoError(t, err, "%s", out)
	}
	require.NoError(t, p.SyncRecords(ctx, liveZone, record("192.0.2.81")), "knotd log:\n%s", n.log)
	assert.False(t, open(liveZone))
	out, err = n.run(ctx, "zone-read", liveZone+".", "www."+liveZone+".", "A")
	require.NoError(t, err, "%s", out)
	assert.Contains(t, string(out), "192.0.2.81")
	assert.ErrorContains(t, p.SyncRecords(ctx, operatorZone, record("192.0.2.82")), "too many transactions")
	assert.True(t, open(operatorZone), "an operator zone keeps its transaction")

	out, err = n.run(ctx, "zone-begin", liveZone+".")
	require.NoError(t, err, "%s", out)
	require.NoError(t, p.AbortStaleZoneTransactions(ctx))
	assert.False(t, open(liveZone))
	assert.True(t, open(operatorZone), "an operator zone keeps its transaction")
	_, err = p.CreateZone(ctx, "blocked.example")
	assert.ErrorContains(t, err, "too many transactions", "an operator zone's transaction blocks configuration changes")
	assert.True(t, open(operatorZone), "an operator zone keeps its transaction")
	out, err = n.run(ctx, "zone-abort", operatorZone+".")
	require.NoError(t, err, "%s", out)

	out, err = n.run(ctx, "zone-begin", liveZone+".")
	require.NoError(t, err, "%s", out)
	_, err = p.CreateZone(ctx, "new.example")
	require.NoError(t, err, "a stale tenant transaction must not block new zones; knotd log:\n%s", n.log)
	assert.False(t, open(liveZone))

	confCtx, confCancel := context.WithCancel(ctx)
	defer confCancel()
	_, err = knot.NewProvisioner(lostBeginExec{socketExec{n.liveKnot}, "conf-begin", confCancel}).CreateZone(confCtx, "lost.example")
	require.ErrorIs(t, err, context.Canceled)
	out, err = n.run(ctx, "conf-begin")
	require.NoError(t, err, "a canceled conf-begin must not leave the transaction open: %s", out)
	out, err = n.run(ctx, "conf-abort")
	require.NoError(t, err, "%s", out)
}
