//go:build knotlive

// Live DNS cluster applier: two appliers, each driving its own knotd, bring
// up topology A from snapshots with CSM faked. Run through
// scripts/knot-lab/run.sh, which grants CAP_NET_ADMIN for the test addresses.
package knot_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/host"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Snapshot validation accepts only unicast addresses outside loopback.
const (
	applierPriIP = "192.0.2.1"
	applierPubIP = "192.0.2.2"
)

// okCSM stands in for CSM: the lab has no firewall to configure.
type okCSM struct{}

func (okCSM) Apply(context.Context, []netip.Addr) (bool, error) { return false, nil }
func (okCSM) Reload(context.Context, []netip.Addr) error        { return nil }
func (okCSM) Verify(context.Context, []netip.Addr, []netip.Addr) (dnscluster.CSMEnforcement, error) {
	return dnscluster.CSMEnforcement{OK: true}, nil
}
func (okCSM) Active(context.Context) (bool, error) { return true, nil }

// applierNode is a knotd with the agent's cluster state and applier.
type applierNode struct {
	*clusterNode
	store    *dnscluster.Store
	applier  *dnscluster.Applier
	mu       sync.Mutex
	restarts int
}

// addLoopbackAddr puts ip on lo for the test and removes it afterwards.
func addLoopbackAddr(t *testing.T, ip string) {
	t.Helper()
	out, err := exec.Command("ip", "addr", "add", ip+"/32", "dev", "lo").CombinedOutput()
	if err != nil && !strings.Contains(string(out), "File exists") {
		t.Fatalf("add %s to lo (needs CAP_NET_ADMIN, which scripts/knot-lab/run.sh grants): %v: %s", ip, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "addr", "del", ip+"/32", "dev", "lo").Run() })
}

// restartKnot stops and starts knotd as the packaged service restart does.
// It runs on the applier's worker, so it reports errors instead of failing
// the test.
func (n *applierNode) restartKnot(ctx context.Context) error {
	n.mu.Lock()
	n.restarts++
	n.mu.Unlock()
	k := n.liveKnot
	if k.cmd != nil {
		_ = k.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-k.done:
		case <-time.After(10 * time.Second):
			_ = k.cmd.Process.Kill()
			<-k.done
		}
		k.cmd = nil
	}
	cmd := exec.Command("knotd", "-C", k.confdb)
	cmd.Stdout, cmd.Stderr = k.log, k.log
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	k.cmd, k.done = cmd, done
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := k.run(ctx, "status"); err == nil && strings.Contains(string(out), "Running") {
			return nil
		}
		select {
		case err := <-done:
			k.cmd = nil
			return fmt.Errorf("knotd exited: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	return errors.New("knotd did not start")
}

func (n *applierNode) restartCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.restarts
}

func newApplierNode(t *testing.T, id, ip string, tenantZones ...string) *applierNode {
	t.Helper()
	addLoopbackAddr(t, ip)
	n := &applierNode{clusterNode: newClusterNodeListening(t, id, ip, false)}
	db, err := state.Open(filepath.Join(n.dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: filepath.Join(n.dir, "state.key")})
	require.NoError(t, err)
	n.store, err = dnscluster.NewStore(db, enc)
	require.NoError(t, err)

	isTenant := func(zone string) bool {
		for _, z := range tenantZones {
			if z == zone {
				return true
			}
		}
		return false
	}
	n.p = knot.NewProvisioner(socketExec{n.liveKnot}).WithOwnershipStore(n.store).
		WithTenantZones(func(z string) (bool, error) { return isTenant(z), nil })
	listener := knot.NewListener(n.p, n.restartKnot, func() ([]byte, error) { return host.ReadKnotTLSPin(n.keyPath) })
	prereq := dnscluster.Prerequisites{KnotVersion: "3.4", KnotTLS: true, CSMTCPInAllow: true, CSMFirewallActive: true, CSMIPv6Filtering: true, Pin: n.pin}
	n.applier = dnscluster.NewApplier(n.store, n.p, okCSM{}, listener, dnscluster.NewTLSProber(),
		func(context.Context) ([]string, error) { return tenantZones, nil },
		func(context.Context) dnscluster.Prerequisites { return prereq },
		id, slog.New(slog.DiscardHandler))
	n.p.WithPrimaryTemplate(n.applier.PrimaryTemplate)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- n.applier.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return n
}

func sealedSnapshot(t *testing.T, req *agentv1.ApplyDNSClusterRequest) *agentv1.ApplyDNSClusterRequest {
	t.Helper()
	sum, err := dnscluster.ClusterDigest(req)
	require.NoError(t, err)
	req.Digest = sum[:]
	return req
}

// applyPair applies a and b to pri and pub at once and returns both results.
func applyPair(t *testing.T, pri, pub *applierNode, a, b *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, *agentv1.ApplyDNSClusterResponse) {
	t.Helper()
	var wg sync.WaitGroup
	var ra, rb *agentv1.ApplyDNSClusterResponse
	var ea, eb error
	wg.Add(2)
	go func() { defer wg.Done(); ra, ea = pri.applier.Apply(context.Background(), a) }()
	go func() { defer wg.Done(); rb, eb = pub.applier.Apply(context.Background(), b) }()
	wg.Wait()
	require.NoError(t, ea)
	require.NoError(t, eb)
	return ra, rb
}

func TestLiveApplierTopologyA(t *testing.T) {
	requireKnotBinaries(t)
	pri := newApplierNode(t, priID, applierPriIP, liveZone)
	pub := newApplierNode(t, pubID, applierPubIP)
	require.Equal(t, "-", pri.certKey(t), "no transfer listener before the cluster snapshot")
	require.Equal(t, "-", pub.certKey(t))

	// A tenant zone exists on the primary before the node joins the cluster.
	_, err := pri.p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "tenant",
		Domains:  []provisioner.DomainInfo{{Name: liveZone, DNSRecords: []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.80", TTL: 300}}}},
	})
	require.NoError(t, err, "knotd log:\n%s", pri.log)

	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)
	publishers := []string{applierPriIP, applierPubIP}
	priReq := sealedSnapshot(t, &agentv1.ApplyDNSClusterRequest{
		Generation: 1, NodeId: priID,
		TsigKeys:           []*agentv1.DNSClusterTSIGKey{{Name: priKey, Secret: secret}},
		Peers:              []*agentv1.DNSClusterPeer{{NodeId: pubID, Addresses: []string{applierPubIP}, Pins: [][]byte{pub.pin}}},
		Primary:            &agentv1.DNSClusterPrimaryRole{TsigKey: priKey, PublisherNodeIds: []string{pubID}},
		PublisherAddresses: publishers,
		LocalAddresses:     []string{applierPriIP},
	})
	pubReq := sealedSnapshot(t, &agentv1.ApplyDNSClusterRequest{
		Generation: 1, NodeId: pubID,
		TsigKeys:           []*agentv1.DNSClusterTSIGKey{{Name: priKey, Secret: secret}},
		Peers:              []*agentv1.DNSClusterPeer{{NodeId: priID, Addresses: []string{applierPriIP}, Pins: [][]byte{pri.pin}}},
		Upstreams:          []*agentv1.DNSClusterUpstream{{PrimaryNodeId: priID, TsigKey: priKey}},
		Secondaries:        []*agentv1.DNSClusterSecondaryZone{{Zone: liveZone, PrimaryNodeId: priID}},
		PublisherAddresses: publishers,
		LocalAddresses:     []string{applierPubIP},
	})

	// Both nodes apply at once: each one's peer probe waits for the other's
	// listener, without the other being READY.
	applyBoth := func(a, b *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, *agentv1.ApplyDNSClusterResponse) {
		return applyPair(t, pri, pub, a, b)
	}
	ra, rb := applyBoth(priReq, pubReq)
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState(), "%s\nknotd log:\n%s", ra.GetReason(), pri.log)
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), "%s\nknotd log:\n%s", rb.GetReason(), pub.log)

	for _, n := range []*applierNode{pri, pub} {
		assert.Equal(t, 1, n.restartCount(), "enabling the listener restarts knotd once")
		assert.Equal(t, base64.StdEncoding.EncodeToString(n.pin), n.certKey(t), "knotd serves the persistent transfer key")
		id := n.applier.Identity(context.Background())
		assert.Equal(t, panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_READY, id.GetState(), id.GetReason())
		assert.Equal(t, []string{n.ip}, id.GetTlsListenAddresses())
		gen, addrs, clustered, err := n.applier.PublisherAddrs()
		require.NoError(t, err)
		assert.Equal(t, uint64(1), gen)
		assert.True(t, clustered)
		assert.Len(t, addrs, 2)
	}
	tmpl, err := pri.applier.PrimaryTemplate()
	require.NoError(t, err)
	assert.Equal(t, dnscluster.PrimaryTemplate, tmpl)
	secondary, err := pub.applier.IsSecondary(liveZone)
	require.NoError(t, err)
	assert.True(t, secondary)

	// The publisher has only a TLS remote, so serving the primary's serial
	// proves a zone transfer over TLS on 853.
	waitFor(t, "publisher to transfer the zone over TLS", 30*time.Second, func() bool {
		want, _ := servedSerial(t, applierPriIP)
		got, rcode := servedSerial(t, applierPubIP)
		return rcode == dns.RcodeSuccess && got == want && want != 0
	})
	resp := query(t, applierPubIP, "www."+liveZone, dns.TypeA, "udp")
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "192.0.2.80", resp.Answer[0].(*dns.A).A.String())

	// A change on the primary reaches the publisher through NOTIFY over TLS.
	_, err = pri.p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "tenant",
		Domains:  []provisioner.DomainInfo{{Name: liveZone, DNSRecords: []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.81", TTL: 300}}}},
	})
	require.NoError(t, err)
	waitFor(t, "publisher to receive the change", 30*time.Second, func() bool {
		resp := query(t, applierPubIP, "www."+liveZone, dns.TypeA, "udp")
		return len(resp.Answer) == 1 && resp.Answer[0].(*dns.A).A.String() == "192.0.2.81"
	})

	// An exact retry returns the stored result without restarting anything.
	ra, rb = applyBoth(priReq, pubReq)
	assert.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState())
	assert.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState())
	assert.Equal(t, 1, pri.restartCount())
	assert.Equal(t, 1, pub.restartCount())

	// An operator listener added later survives the withdrawal.
	for _, args := range [][]string{{"conf-begin"}, {"conf-set", "server.listen-tls", applierPriIP + "@8853"}, {"conf-commit"}} {
		out, err := pri.run(context.Background(), args...)
		require.NoError(t, err, "%v: %s", args, out)
	}

	// Cancellation: an empty snapshot withdraws both nodes.
	empty := func(id string) *agentv1.ApplyDNSClusterRequest {
		return sealedSnapshot(t, &agentv1.ApplyDNSClusterRequest{Generation: 2, NodeId: id})
	}
	ra, rb = applyBoth(empty(priID), empty(pubID))
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState(), "%s\nknotd log:\n%s", ra.GetReason(), pri.log)
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), "%s\nknotd log:\n%s", rb.GetReason(), pub.log)
	for _, n := range []*applierNode{pri, pub} {
		assert.Equal(t, 2, n.restartCount(), "removing the listener restarts knotd once more")
		// knotd keeps its loaded credentials until a restart without TLS
		// remotes, so cert-key proves nothing here; the socket does.
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(n.ip, "853"), 2*time.Second)
		if err == nil {
			_ = conn.Close()
		}
		assert.Error(t, err, "nothing listens on %s@853 after withdrawal", n.ip)
		assert.Equal(t, panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_STANDALONE, n.applier.Identity(context.Background()).GetState())
		owned, err := n.store.Owned()
		require.NoError(t, err)
		assert.Empty(t, owned.Objects, "every agent object is removed")
	}
	out, err := pri.run(context.Background(), "conf-read", "server.listen-tls")
	require.NoError(t, err, "%s", out)
	assert.Equal(t, "server.listen-tls = "+applierPriIP+"@8853", strings.TrimSpace(string(out)), "only the agent's value is removed")
	_, rcode := servedSerial(t, applierPubIP)
	assert.NotEqual(t, dns.RcodeSuccess, rcode, "the publisher's copy is purged")
	_, rcode = servedSerial(t, applierPriIP)
	assert.Equal(t, dns.RcodeSuccess, rcode, "the primary keeps serving its tenant zone")
	tmpl, err = pri.applier.PrimaryTemplate()
	require.NoError(t, err)
	assert.Empty(t, tmpl)
}

// clusterConf reads the agent-owned configuration sections for comparison.
// The key section carries secrets, so callers compare it and never print it.
func (n *applierNode) clusterConf(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, section := range []string{"key", "remote", "acl", "template", "zone", "server"} {
		out, err := n.run(context.Background(), "conf-read", section)
		require.NoError(t, err, "conf-read %s", section)
		b.Write(out)
	}
	return b.String()
}

// A publisher staged while its primary has no confirmed zone: the primary
// lists it, it gets the primary as upstream and peer with no secondaries,
// and both bring up their listeners and probe each other before the first
// transfer. Repeating the same content changes nothing; the zone is copied
// once it is confirmed, and withdrawal removes the staged objects.
func TestLiveApplierStagedPublisher(t *testing.T) {
	requireKnotBinaries(t)
	pri := newApplierNode(t, priID, applierPriIP, liveZone)
	pub := newApplierNode(t, pubID, applierPubIP)
	_, err := pri.p.Provision(context.Background(), &provisioner.TenantInfo{
		Username: "tenant",
		Domains:  []provisioner.DomainInfo{{Name: liveZone, DNSRecords: []provisioner.DNSRecord{{Name: "www", Type: "A", Data: "192.0.2.80", TTL: 300}}}},
	})
	require.NoError(t, err, "knotd log:\n%s", pri.log)

	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)
	publishers := []string{applierPriIP}
	priReq := func(gen uint64) *agentv1.ApplyDNSClusterRequest {
		return sealedSnapshot(t, &agentv1.ApplyDNSClusterRequest{
			Generation: gen, NodeId: priID,
			TsigKeys:           []*agentv1.DNSClusterTSIGKey{{Name: priKey, Secret: secret}},
			Peers:              []*agentv1.DNSClusterPeer{{NodeId: pubID, Addresses: []string{applierPubIP}, Pins: [][]byte{pub.pin}}},
			Primary:            &agentv1.DNSClusterPrimaryRole{TsigKey: priKey, PublisherNodeIds: []string{pubID}},
			PublisherAddresses: publishers,
			LocalAddresses:     []string{applierPriIP},
		})
	}
	pubReq := func(gen uint64, zones ...string) *agentv1.ApplyDNSClusterRequest {
		req := &agentv1.ApplyDNSClusterRequest{
			Generation: gen, NodeId: pubID,
			TsigKeys:           []*agentv1.DNSClusterTSIGKey{{Name: priKey, Secret: secret}},
			Peers:              []*agentv1.DNSClusterPeer{{NodeId: priID, Addresses: []string{applierPriIP}, Pins: [][]byte{pri.pin}}},
			Upstreams:          []*agentv1.DNSClusterUpstream{{PrimaryNodeId: priID, TsigKey: priKey}},
			PublisherAddresses: publishers,
			LocalAddresses:     []string{applierPubIP},
		}
		for _, z := range zones {
			req.Secondaries = append(req.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: z, PrimaryNodeId: priID})
		}
		return sealedSnapshot(t, req)
	}

	ra, rb := applyPair(t, pri, pub, priReq(1), pubReq(1))
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState(), "%s\nknotd log:\n%s", ra.GetReason(), pri.log)
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), "%s\nknotd log:\n%s", rb.GetReason(), pub.log)
	assert.Zero(t, rb.GetAppliedZones())
	for _, n := range []*applierNode{pri, pub} {
		assert.Equal(t, 1, n.restartCount(), "enabling the listener restarts knotd once")
		assert.Equal(t, base64.StdEncoding.EncodeToString(n.pin), n.certKey(t))
		id := n.applier.Identity(context.Background())
		assert.Equal(t, panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_READY, id.GetState(), id.GetReason())
		assert.Equal(t, []string{n.ip}, id.GetTlsListenAddresses())
	}
	_, rcode := servedSerial(t, applierPubIP)
	assert.NotEqual(t, dns.RcodeSuccess, rcode, "no zone is copied before it is confirmed")

	// The same content under a new generation: no restart, no Knot change.
	priConf, pubConf := pri.clusterConf(t), pub.clusterConf(t)
	ra, rb = applyPair(t, pri, pub, priReq(2), pubReq(2))
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState(), ra.GetReason())
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), rb.GetReason())
	assert.Equal(t, 1, pri.restartCount())
	assert.Equal(t, 1, pub.restartCount())
	assert.True(t, priConf == pri.clusterConf(t), "primary configuration unchanged")
	assert.True(t, pubConf == pub.clusterConf(t), "publisher configuration unchanged")

	// The zone is confirmed: the publisher copies it over TLS.
	ra, rb = applyPair(t, pri, pub, priReq(3), pubReq(3, liveZone))
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState(), ra.GetReason())
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), "%s\nknotd log:\n%s", rb.GetReason(), pub.log)
	assert.Equal(t, 1, pub.restartCount(), "adding a secondary does not restart knotd")
	waitFor(t, "publisher to transfer the zone over TLS", 30*time.Second, func() bool {
		want, _ := servedSerial(t, applierPriIP)
		got, rcode := servedSerial(t, applierPubIP)
		return rcode == dns.RcodeSuccess && got == want && want != 0
	})

	// Back to a staged upstream, then withdrawal: everything is removed.
	_, rb = applyPair(t, pri, pub, priReq(4), pubReq(4))
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), rb.GetReason())
	_, rcode = servedSerial(t, applierPubIP)
	assert.NotEqual(t, dns.RcodeSuccess, rcode, "the removed secondary is purged")
	empty := func(id string) *agentv1.ApplyDNSClusterRequest {
		return sealedSnapshot(t, &agentv1.ApplyDNSClusterRequest{Generation: 5, NodeId: id})
	}
	ra, rb = applyPair(t, pri, pub, empty(priID), empty(pubID))
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, ra.GetState(), ra.GetReason())
	require.Equal(t, agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED, rb.GetState(), rb.GetReason())
	for _, n := range []*applierNode{pri, pub} {
		owned, err := n.store.Owned()
		require.NoError(t, err)
		assert.Empty(t, owned.Objects, "every agent object is removed")
		out, err := n.run(context.Background(), "conf-read", "template")
		require.NoError(t, err)
		assert.NotContains(t, string(out), "phc-", "no agent template is left")
		assert.Equal(t, panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_STANDALONE, n.applier.Identity(context.Background()).GetState())
	}
}
