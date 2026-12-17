package dnscluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	tSelf    = "00000000-0000-4000-8000-000000000001"
	tPub     = "00000000-0000-4000-8000-00000000000a" // publisher of this node's zones
	tPri     = "00000000-0000-4000-8000-00000000000b" // primary this node pulls from
	tSelfKey = "phc-00000000000040008000000000000001-g1"
	tPriKey  = "phc-0000000000004000800000000000000b-g1"
	tSecZone = "sec.example"
)

var (
	stApplied   = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED
	stConflicts = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED_WITH_CONFLICTS
	stProgress  = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_IN_PROGRESS
	stFailed    = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_FAILED
	stBlocked   = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_BLOCKED

	nodeStandalone = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_STANDALONE
	nodeReady      = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_READY
	nodeDegraded   = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_DEGRADED
	nodeBlocked    = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_BLOCKED
	nodeMissing    = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_PREREQUISITES_MISSING
)

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b + byte(i)
	}
	return out
}

// snapReq is a primary-and-publisher snapshot: this node publishes to tPub
// and pulls tSecZone from tPri.
func snapReq(t *testing.T, gen uint64, mutate ...func(*agentv1.ApplyDNSClusterRequest)) *agentv1.ApplyDNSClusterRequest {
	t.Helper()
	req := &agentv1.ApplyDNSClusterRequest{
		Generation: gen,
		NodeId:     tSelf,
		TsigKeys:   []*agentv1.DNSClusterTSIGKey{{Name: tSelfKey, Secret: bytes32(1)}, {Name: tPriKey, Secret: bytes32(2)}},
		Peers: []*agentv1.DNSClusterPeer{
			{NodeId: tPub, Addresses: []string{"192.0.2.10"}, Pins: [][]byte{bytes32(0x10)}},
			{NodeId: tPri, Addresses: []string{"192.0.2.20"}, Pins: [][]byte{bytes32(0x20)}},
		},
		Primary:            &agentv1.DNSClusterPrimaryRole{TsigKey: tSelfKey, PublisherNodeIds: []string{tPub}},
		Upstreams:          []*agentv1.DNSClusterUpstream{{PrimaryNodeId: tPri, TsigKey: tPriKey}},
		Secondaries:        []*agentv1.DNSClusterSecondaryZone{{Zone: tSecZone, PrimaryNodeId: tPri}},
		PublisherAddresses: []string{"192.0.2.1", "192.0.2.10"},
		LocalAddresses:     []string{"192.0.2.1"},
	}
	for _, m := range mutate {
		m(req)
	}
	sealReq(t, req)
	return req
}

func sealReq(t *testing.T, req *agentv1.ApplyDNSClusterRequest) {
	t.Helper()
	req.Digest = nil
	sum, err := ClusterDigest(req)
	require.NoError(t, err)
	req.Digest = sum[:]
}

func emptyReq(t *testing.T, gen uint64) *agentv1.ApplyDNSClusterRequest {
	t.Helper()
	req := &agentv1.ApplyDNSClusterRequest{Generation: gen, NodeId: tSelf}
	sealReq(t, req)
	return req
}

// withoutSecondary drops tSecZone and the upstream it needs.
func withoutSecondary(r *agentv1.ApplyDNSClusterRequest) {
	r.Secondaries, r.Upstreams = nil, nil
	r.TsigKeys = r.TsigKeys[:1]
	r.Peers = r.Peers[:1]
}

type recorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *recorder) add(c string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
}

func (r *recorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

func (r *recorder) count(c string) int {
	n := 0
	for _, got := range r.list() {
		if got == c {
			n++
		}
	}
	return n
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = nil
}

// fakeKnot keeps ownership in the store like the Knot provisioner does:
// added secondaries become owned, removed ones stay owned until purged.
type fakeKnot struct {
	rec        *recorder
	st         *Store
	mu         sync.Mutex
	gate       chan struct{} // ApplyCluster waits for it when set
	started    chan struct{} // closed when ApplyCluster first runs
	startOnce  sync.Once
	applyErr   error
	changed    bool
	conflicts  []Conflict
	staleRemov []string // reported as removed whether owned or not
	purgeErr   error
	finalErr   error
	managed    []string
	effective  string // ClusterPolicyApplied: "new", "old" or "unreadable"
}

func (k *fakeKnot) ClusterPolicyApplied(context.Context, *Snapshot, []string) (bool, error) {
	k.rec.add("knot.policy-check")
	k.mu.Lock()
	defer k.mu.Unlock()
	switch k.effective {
	case "new":
		return true, nil
	case "unreadable":
		return false, errors.New("conf-read remote failed")
	}
	return false, nil
}

func (k *fakeKnot) ApplyCluster(ctx context.Context, s *Snapshot, managed []string, owned OwnedObjects) (ClusterKnotResult, OwnedObjects, error) {
	k.rec.add("knot.apply")
	if k.started != nil {
		k.startOnce.Do(func() { close(k.started) })
	}
	k.mu.Lock()
	gate, applyErr, changed, conflicts, stale := k.gate, k.applyErr, k.changed, k.conflicts, k.staleRemov
	k.managed = slices.Clone(managed)
	k.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ClusterKnotResult{}, owned, ctx.Err()
		}
	}
	if applyErr != nil {
		return ClusterKnotResult{}, owned, applyErr
	}
	durable, err := k.st.Owned()
	if err != nil {
		return ClusterKnotResult{}, owned, err
	}
	res := ClusterKnotResult{Changed: changed, Conflicts: conflicts}
	for _, z := range slices.Sorted(maps.Keys(s.Secondaries)) {
		if !slices.Contains(durable.SecondaryZones, z) {
			res.Added = append(res.Added, z)
			durable.SecondaryZones = append(durable.SecondaryZones, z)
			res.Changed = true
		}
	}
	for _, z := range durable.SecondaryZones {
		if _, ok := s.Secondaries[z]; !ok {
			res.Removed = append(res.Removed, z)
		}
	}
	for _, z := range stale {
		if !slices.Contains(res.Removed, z) {
			res.Removed = append(res.Removed, z)
		}
	}
	if err := k.st.SetOwned(durable); err != nil {
		return res, owned, err
	}
	return res, durable, nil
}

func (k *fakeKnot) FinalizeCluster(_ context.Context, _ *Snapshot, _ OwnedObjects) error {
	k.rec.add("knot.finalize")
	return k.finalErr
}

func (k *fakeKnot) PurgeSecondary(_ context.Context, zone string, owned OwnedObjects) error {
	k.rec.add("knot.purge " + zone)
	if k.purgeErr != nil {
		return k.purgeErr
	}
	durable, err := k.st.Owned()
	if err != nil {
		return err
	}
	if !slices.Contains(durable.SecondaryZones, zone) {
		return fmt.Errorf("zone is not an agent-owned secondary: %s", zone)
	}
	durable.SecondaryZones = slices.DeleteFunc(durable.SecondaryZones, func(z string) bool { return z == zone })
	return k.st.SetOwned(durable)
}

func (k *fakeKnot) RefreshZone(_ context.Context, zone string) error {
	k.rec.add("knot.refresh " + zone)
	return nil
}

type fakeCSM struct {
	rec         *recorder
	mu          sync.Mutex
	applyErr    error
	changed     bool
	verifyErr   error
	enf         []CSMEnforcement // consumed in order; the last one repeats
	peers       []netip.Addr
	inactive    bool
	activeErr   error
	activeProbe func() (bool, error)
	reloadEnf   []CSMEnforcement // replaces enf after a reload
	reloadErr   error
	onReload    func()
}

func (c *fakeCSM) Reload(_ context.Context, peers []netip.Addr) error {
	c.rec.add("csm.reload")
	if c.onReload != nil {
		c.onReload()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peers = slices.Clone(peers)
	if c.reloadEnf != nil {
		c.enf = c.reloadEnf
	}
	return c.reloadErr
}

func (c *fakeCSM) setActive(active bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inactive = !active
}

// Active is not recorded: the heartbeat asks it, not an apply.
func (c *fakeCSM) Active(context.Context) (bool, error) {
	c.mu.Lock()
	if probe := c.activeProbe; probe != nil {
		c.mu.Unlock()
		return probe()
	}
	defer c.mu.Unlock()
	return !c.inactive, c.activeErr
}

func TestCSMActivityDoesNotOverwriteNewVerification(t *testing.T) {
	for _, nextGeneration := range []bool{false, true} {
		t.Run(fmt.Sprint(nextGeneration), func(t *testing.T) {
			f := newFixture(t)
			require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
			started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			f.csm.mu.Lock()
			f.csm.activeProbe = func() (bool, error) {
				close(started)
				<-release
				return false, nil
			}
			f.csm.mu.Unlock()
			go func() { f.a.checkCSMActive(t.Context()); close(done) }()
			<-started
			if nextGeneration {
				require.Equal(t, stApplied, f.apply(snapReq(t, 2)).GetState())
			} else {
				f.a.verifyNow()
				f.waitIdle()
			}
			close(release)
			<-done
			assert.Equal(t, nodeReadyState, f.a.view.Load().state, "an old probe must not invalidate a newer complete verification")
		})
	}
}

func (c *fakeCSM) Apply(_ context.Context, peers []netip.Addr) (bool, error) {
	c.rec.add("csm.apply")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peers = slices.Clone(peers)
	return c.changed, c.applyErr
}

func (c *fakeCSM) Verify(_ context.Context, _, local []netip.Addr) (CSMEnforcement, error) {
	c.rec.add("csm.verify")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verifyErr != nil {
		return CSMEnforcement{}, c.verifyErr
	}
	if len(c.enf) == 0 {
		return CSMEnforcement{OK: true}, nil
	}
	e := c.enf[0]
	if len(c.enf) > 1 {
		c.enf = c.enf[1:]
	}
	return e, nil
}

type fakeListener struct {
	rec       *recorder
	mu        sync.Mutex
	changed   bool
	ensureErr error
	verifyErr error
	local     []netip.Addr
	gate      chan struct{} // EnsureListener waits for it when set
	entered   chan struct{} // closed when EnsureListener reaches the gate
}

func (l *fakeListener) EnsureListener(_ context.Context, local []netip.Addr) (bool, error) {
	l.rec.add("listener.ensure")
	l.mu.Lock()
	gate, entered := l.gate, l.entered
	l.gate, l.entered = nil, nil
	l.mu.Unlock()
	if gate != nil {
		close(entered)
		<-gate
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.local = slices.Clone(local)
	return l.changed, l.ensureErr
}

func (l *fakeListener) VerifyListener(_ context.Context, _ []netip.Addr) error {
	l.rec.add("listener.verify")
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verifyErr
}

type fakeProbe struct {
	rec      *recorder
	mu       sync.Mutex
	failures int // fail this many calls, then succeed
	err      error
	hang     chan struct{} // closed when a call hangs until its context ends
}

func (p *fakeProbe) VerifyPeers(ctx context.Context, _ *Snapshot) error {
	p.rec.add("probe.peers")
	p.mu.Lock()
	hang := p.hang
	p.hang = nil
	p.mu.Unlock()
	if hang != nil {
		// An unreachable peer: the handshake runs until the pass ends.
		close(hang)
		<-ctx.Done()
		return ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	if p.failures > 0 {
		p.failures--
		return errors.New("peer listener not reachable")
	}
	return nil
}

// failingStore fails one store write, once, to simulate a crash between an
// external effect and its checkpoint.
type failingStore struct {
	*Store
	mu             sync.Mutex
	failStep       Step
	failApplied    bool
	failCleanup    bool
	failResult     bool
	failEnrollment bool
}

var errInjected = errors.New("injected state write failure")

func (f *failingStore) EndEnrollment() (bool, error) {
	f.mu.Lock()
	fail := f.failEnrollment
	f.failEnrollment = false
	f.mu.Unlock()
	if fail {
		return false, errInjected
	}
	return f.Store.EndEnrollment()
}

func (f *failingStore) SetResult(gen uint64, resp *agentv1.ApplyDNSClusterResponse) error {
	f.mu.Lock()
	fail := f.failResult
	f.failResult = false
	f.mu.Unlock()
	if fail {
		return errInjected
	}
	return f.Store.SetResult(gen, resp)
}

func (f *failingStore) MarkStep(gen uint64, step Step) error {
	f.mu.Lock()
	fail := f.failStep != StepNone && f.failStep == step
	if fail {
		f.failStep = StepNone
	}
	f.mu.Unlock()
	if fail {
		return errInjected
	}
	return f.Store.MarkStep(gen, step)
}

func (f *failingStore) MarkApplied(gen uint64, resp *agentv1.ApplyDNSClusterResponse) error {
	f.mu.Lock()
	fail := f.failApplied
	f.failApplied = false
	f.mu.Unlock()
	if fail {
		return errInjected
	}
	return f.Store.MarkApplied(gen, resp)
}

func (f *failingStore) MarkZoneCleanup(gen uint64, zone string) error {
	f.mu.Lock()
	fail := f.failCleanup
	f.failCleanup = false
	f.mu.Unlock()
	if fail {
		return errInjected
	}
	return f.Store.MarkZoneCleanup(gen, zone)
}

type fixture struct {
	t        *testing.T
	path     string
	keyPath  string
	db       *state.Store
	store    *Store
	rec      *recorder
	knot     *fakeKnot
	csm      *fakeCSM
	listener *fakeListener
	probe    *fakeProbe
	prereq   Prerequisites
	tenants  []string
	pmu      sync.Mutex
	onPrereq func() // runs before each prerequisite read when set
	a        *Applier
}

var quietLog = slog.New(slog.DiscardHandler)

func readyPrereq() Prerequisites {
	return Prerequisites{KnotVersion: "3.5.10", KnotTLS: true, CSMTCPInAllow: true, CSMFirewallActive: true, CSMIPv6Filtering: true, Pin: bytes32(0x30)}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{t: t, path: filepath.Join(dir, "agent.state"), keyPath: filepath.Join(dir, "state.key"), prereq: readyPrereq()}
	f.openStore()
	t.Cleanup(func() { _ = f.db.Close() })
	f.newApplier()
	return f
}

func (f *fixture) openStore() {
	f.t.Helper()
	db, err := state.Open(f.path)
	require.NoError(f.t, err)
	enc, err := state.NewEncryptor(db, state.KeyFiles{StateKey: f.keyPath})
	require.NoError(f.t, err)
	st, err := NewStore(db, enc)
	require.NoError(f.t, err)
	f.db, f.store = db, st
}

// newApplier builds a fresh applier with fresh fakes on the same store, as
// after an agent restart.
func (f *fixture) newApplier() *Applier {
	f.t.Helper()
	f.rec = &recorder{}
	f.knot = &fakeKnot{rec: f.rec, st: f.store}
	f.csm = &fakeCSM{rec: f.rec}
	f.listener = &fakeListener{rec: f.rec}
	f.probe = &fakeProbe{rec: f.rec}
	a := NewApplier(f.store, f.knot, f.csm, f.listener, f.probe,
		func(context.Context) ([]string, error) {
			f.pmu.Lock()
			defer f.pmu.Unlock()
			return slices.Clone(f.tenants), nil
		},
		func(context.Context) Prerequisites {
			f.pmu.Lock()
			hook := f.onPrereq
			f.pmu.Unlock()
			if hook != nil {
				hook()
			}
			f.pmu.Lock()
			defer f.pmu.Unlock()
			return f.prereq
		},
		tSelf, quietLog)
	fastRetries(a)
	f.a = a
	f.t.Cleanup(a.shutdown)
	return a
}

func fastRetries(a *Applier) {
	a.csmRetry = retryPolicy{attempts: 3}
	a.listenRetry = retryPolicy{attempts: 2}
	a.probeRetry = retryPolicy{attempts: 3}
}

func (f *fixture) apply(req *agentv1.ApplyDNSClusterRequest) *agentv1.ApplyDNSClusterResponse {
	f.t.Helper()
	resp, err := f.a.Apply(context.Background(), req)
	require.NoError(f.t, err)
	return resp
}

func (f *fixture) result(gen uint64, cursor string) (*agentv1.ApplyDNSClusterResponse, error) {
	return f.a.Result(context.Background(), &agentv1.DNSClusterResultRequest{Generation: gen, Cursor: cursor})
}

func (f *fixture) identity() *panelv1.DNSClusterIdentity {
	return f.a.Identity(context.Background())
}

// waitIdle waits for the running job to finish.
func (f *fixture) waitIdle() {
	f.t.Helper()
	require.Eventually(f.t, func() bool {
		f.a.mu.Lock()
		defer f.a.mu.Unlock()
		return f.a.running == nil
	}, 10*time.Second, 5*time.Millisecond)
}

// A publisher staged before its primary has a confirmed zone gets the
// upstream, key and peer with no secondaries. It applies, opens its
// listener and probes the primary; a repeat changes nothing.
func TestApplyUpstreamWithoutSecondaries(t *testing.T) {
	f := newFixture(t)
	staged := func(r *agentv1.ApplyDNSClusterRequest) {
		r.Primary, r.Secondaries = nil, nil
		r.TsigKeys = r.TsigKeys[1:]
		r.Peers = r.Peers[1:]
		r.PublisherAddresses = []string{"192.0.2.20"}
	}
	resp := f.apply(snapReq(t, 1, staged))
	require.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Zero(t, resp.GetAppliedZones())
	assert.Equal(t, []string{
		"knot.apply", "csm.apply", "csm.verify", "listener.ensure", "listener.verify", "probe.peers", "knot.finalize",
	}, f.rec.list())
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.20")}, f.csm.peers)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, f.listener.local, "the listener is enabled")
	id := f.identity()
	assert.Equal(t, nodeReady, id.GetState(), id.GetReason())
	assert.Equal(t, []string{"192.0.2.1"}, id.GetTlsListenAddresses())
	tmpl, err := f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Empty(t, tmpl, "a publisher has no primary template")

	// The same content again: no secondary is added, refreshed or purged.
	f.rec.reset()
	resp = f.apply(snapReq(t, 2, staged))
	require.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Equal(t, []string{
		"knot.apply", "csm.apply", "csm.verify", "listener.ensure", "listener.verify", "probe.peers", "knot.finalize",
	}, f.rec.list())
	owned, err := f.store.Owned()
	require.NoError(t, err)
	assert.Empty(t, owned.SecondaryZones)
	assert.Equal(t, nodeReady, f.identity().GetState())
}

func TestApplyHappyPathOrder(t *testing.T) {
	f := newFixture(t)
	f.tenants = []string{"tenant.example"}
	resp := f.apply(snapReq(t, 1))

	assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Equal(t, uint64(1), resp.GetGeneration())
	assert.Equal(t, uint32(1), resp.GetAppliedZones())
	assert.Empty(t, resp.GetNextCursor())
	assert.Equal(t, []string{
		"knot.apply", "csm.apply", "csm.verify", "listener.ensure", "listener.verify", "probe.peers",
		"knot.refresh " + tSecZone, "knot.finalize",
	}, f.rec.list())
	assert.Equal(t, []string{"tenant.example"}, f.knot.managed)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.20")}, f.csm.peers)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, f.listener.local)

	applied, err := f.store.Applied()
	require.NoError(t, err)
	assert.Equal(t, uint64(1), applied.Generation, "applied persistence comes last")
	j, err := f.store.Journal(1)
	require.NoError(t, err)
	assert.Equal(t, StepComplete, j.Step)

	id := f.identity()
	assert.Equal(t, nodeReady, id.GetState(), id.GetReason())
	assert.Equal(t, uint64(1), id.GetDesiredGeneration())
	assert.Equal(t, uint64(1), id.GetAppliedGeneration())
	assert.Equal(t, []string{"192.0.2.1"}, id.GetTlsListenAddresses())
	assert.Equal(t, bytes32(0x30), id.GetTlsPin())

	tmpl, err := f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Equal(t, PrimaryTemplate, tmpl)
	gen, addrs, clustered, err := f.a.PublisherAddrs()
	require.NoError(t, err)
	assert.Equal(t, uint64(1), gen)
	assert.True(t, clustered)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.10")}, addrs)

	secondary, err := f.a.IsSecondary(tSecZone + ".")
	require.NoError(t, err)
	assert.True(t, secondary)
	secondary, err = f.a.IsSecondary("tenant.example")
	require.NoError(t, err)
	assert.False(t, secondary)
}

func TestSameGenerationRetryReturnsStoredResult(t *testing.T) {
	f := newFixture(t)
	req := snapReq(t, 1)
	first := f.apply(req)
	require.Equal(t, stApplied, first.GetState())
	f.rec.reset()

	again := f.apply(req)
	assert.True(t, proto.Equal(first, again))
	assert.Empty(t, f.rec.list(), "a verified success is returned without touching Knot, CSM or the listener")

	// Once verification no longer holds, the retry re-runs it.
	f.listener.verifyErr = errors.New("knotd does not listen on 192.0.2.1@853")
	f.a.verifyNow()
	f.waitIdle()
	f.listener.verifyErr = nil
	f.rec.reset()
	again = f.apply(req)
	assert.Equal(t, stApplied, again.GetState())
	assert.Contains(t, f.rec.list(), "knot.apply")
}

func TestResumeAfterCrashAtFirewallStep(t *testing.T) {
	f := newFixture(t)
	f.csm.applyErr = errors.New("csm reload failed")
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stFailed, resp.GetState())
	assert.Contains(t, resp.GetReason(), "csm reload failed")
	j, err := f.store.Journal(1)
	require.NoError(t, err)
	assert.Equal(t, StepPolicy, j.Step, "the policy step finished before the failure")
	assert.Equal(t, nodeDegraded, f.identity().GetState())
	assert.NotContains(t, f.rec.list(), "listener.ensure")

	f.newApplier()
	require.NoError(t, f.a.Resume(context.Background()))
	f.waitIdle()
	res, err := f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState(), res.GetReason())
	calls := f.rec.list()
	require.NotEmpty(t, calls)
	assert.Equal(t, "knot.apply", calls[0], "the policy is re-verified before the firewall step resumes")
	assert.Equal(t, "csm.apply", calls[1])
	assert.NotContains(t, calls, "knot.refresh "+tSecZone, "the secondary was added before the crash; Knot refreshes it itself")
	assert.Equal(t, nodeReady, f.identity().GetState())
}

// hookStore runs a hook once, right after a HighWater read.
type hookStore struct {
	*Store
	mu    sync.Mutex
	after func()
}

func (h *hookStore) HighWater() (uint64, [32]byte, error) {
	gen, digest, err := h.Store.HighWater()
	h.mu.Lock()
	fn := h.after
	h.after = nil
	h.mu.Unlock()
	if fn != nil {
		fn()
	}
	return gen, digest, err
}

// A newer generation the panel applies while Resume reads the accepted one
// supersedes it; Resume must not start the old generation and report the
// node's state unreadable.
func TestResumeSupersededByConcurrentApply(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	a := f.newApplier()
	a.st = &hookStore{Store: f.store, after: func() {
		resp, err := a.Apply(context.Background(), snapReq(t, 2, withoutSecondary))
		assert.NoError(t, err)
		assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	}}
	require.NoError(t, a.Resume(context.Background()))
	f.waitIdle()
	id := f.identity()
	assert.Equal(t, nodeReady, id.GetState(), id.GetReason())
	assert.Equal(t, uint64(2), id.GetAppliedGeneration())
	res, err := f.result(2, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState(), res.GetReason())

	// A pass of an older generation that still starts is superseded, not
	// a sign of unreadable state.
	f.rec.reset()
	a.mu.Lock()
	j := a.startLocked(1, [32]byte{})
	a.mu.Unlock()
	<-j.done
	assert.Contains(t, j.resp.GetReason(), "superseded by 2")
	assert.False(t, j.stored)
	assert.Empty(t, f.rec.list(), "nothing is applied")
	assert.Equal(t, nodeReady, f.identity().GetState())
}

func TestRemovedSecondaryThatBecameTenantPrimaryIsNotPurged(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	// The zone moved here as a tenant primary; even a stale removal report
	// from Knot must not purge it.
	f.tenants = []string{tSecZone}
	f.knot.staleRemov = []string{tSecZone}
	f.rec.reset()
	resp := f.apply(snapReq(t, 2, withoutSecondary))
	assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Zero(t, f.rec.count("knot.purge "+tSecZone))
}

func TestPurgeIsIdempotentAcrossUncheckpointedEffect(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())

	fs := &failingStore{Store: f.store, failCleanup: true}
	f.a.st = fs
	f.rec.reset()
	resp := f.apply(snapReq(t, 2, withoutSecondary))
	assert.Equal(t, stFailed, resp.GetState())
	assert.Equal(t, 1, f.rec.count("knot.purge "+tSecZone))
	assert.Equal(t, nodeDegraded, f.identity().GetState(), "pending cleanup is not READY")

	// Restart. Knot reports the zone as removed again, but it is no longer
	// owned: the purge already happened and is not repeated.
	f.newApplier()
	f.knot.staleRemov = []string{tSecZone}
	require.NoError(t, f.a.Resume(context.Background()))
	f.waitIdle()
	res, err := f.result(2, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState(), res.GetReason())
	assert.Zero(t, f.rec.count("knot.purge "+tSecZone))
	j, err := f.store.Journal(2)
	require.NoError(t, err)
	assert.Equal(t, []string{tSecZone}, j.CleanedZones)
}

func TestCSMVerifyFailureDegradesWithoutListener(t *testing.T) {
	f := newFixture(t)
	f.csm.enf = []CSMEnforcement{{Reasons: []string{"port 853 open to everyone in csm firewall.tcp_in"}}}
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stFailed, resp.GetState())
	assert.Contains(t, resp.GetReason(), "port 853 open to everyone in csm firewall.tcp_in")
	assert.NotContains(t, f.rec.list(), "listener.ensure")
	id := f.identity()
	assert.Equal(t, nodeDegraded, id.GetState())
	assert.Contains(t, id.GetReason(), "port 853 open to everyone")
	_, _, _, err := f.a.PublisherAddrs()
	assert.Error(t, err)
}

func TestCSMVerifyRetriesTransientResults(t *testing.T) {
	f := newFixture(t)
	f.csm.enf = []CSMEnforcement{{Reasons: []string{"csm firewall rules unreadable"}}, {OK: true, Warnings: []string{"192.0.2.99 is trusted on every port"}}}
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Equal(t, 2, f.rec.count("csm.verify"))
	assert.Equal(t, []string{"192.0.2.99 is trusted on every port"}, f.identity().GetCsmWarnings())
}

// Live rules that drifted from what CSM reports loaded are repaired with
// one forced reload when the apply found nothing to change. Reasons a
// reload cannot fix never reload, and an apply that just reloaded is not
// repeated.
func TestCSMDriftForcesOneReload(t *testing.T) {
	drifted := CSMEnforcement{Reasons: []string{"853 peer rule not active"}, Drifted: true}
	t.Run("repaired", func(t *testing.T) {
		f := newFixture(t)
		f.csm.enf = []CSMEnforcement{drifted}
		f.csm.reloadEnf = []CSMEnforcement{{OK: true}}
		resp := f.apply(snapReq(t, 1))
		assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
		assert.Equal(t, 1, f.rec.count("csm.reload"))
	})
	t.Run("readiness during restart", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		f.csm.enf = []CSMEnforcement{drifted}
		f.csm.reloadEnf = []CSMEnforcement{{OK: true}}
		f.csm.onReload = func() {
			assert.Equal(t, nodeDegraded, f.identity().GetState())
			_, _, _, err := f.a.PublisherAddrs()
			assert.Error(t, err)
		}
		f.a.verifyNow()
		f.waitIdle()
		assert.Equal(t, 1, f.rec.count("csm.reload"))
		assert.Equal(t, nodeReady, f.identity().GetState())
	})
	t.Run("still drifted", func(t *testing.T) {
		f := newFixture(t)
		f.csm.enf = []CSMEnforcement{drifted}
		resp := f.apply(snapReq(t, 1))
		assert.Equal(t, stFailed, resp.GetState())
		assert.Contains(t, resp.GetReason(), "853 peer rule not active")
		assert.Equal(t, 1, f.rec.count("csm.reload"))

		// A drift the reload did not fix is not reloaded again every pass.
		f.apply(snapReq(t, 2))
		assert.Equal(t, 1, f.rec.count("csm.reload"), "one reload per drift")

		// Once verified, a new drift reloads again.
		f.csm.enf = []CSMEnforcement{{OK: true}}
		require.Equal(t, stApplied, f.apply(snapReq(t, 3)).GetState())
		f.csm.enf = []CSMEnforcement{drifted}
		f.csm.reloadEnf = []CSMEnforcement{{OK: true}}
		require.Equal(t, stApplied, f.apply(snapReq(t, 4)).GetState())
		assert.Equal(t, 2, f.rec.count("csm.reload"))
	})
	t.Run("pass without peers preserves the drift episode", func(t *testing.T) {
		f := newFixture(t)
		f.csm.enf = []CSMEnforcement{drifted}
		require.Equal(t, stFailed, f.apply(snapReq(t, 1)).GetState())
		require.Equal(t, stApplied, f.apply(emptyReq(t, 2)).GetState())
		require.Equal(t, stFailed, f.apply(snapReq(t, 3)).GetState())
		f.a.verifyNow()
		f.waitIdle()
		assert.Equal(t, 1, f.rec.count("csm.reload"))
		f.csm.enf = []CSMEnforcement{{OK: true}}
		f.a.verifyNow()
		f.waitIdle()
		f.csm.enf = []CSMEnforcement{drifted}
		f.a.verifyNow()
		f.waitIdle()
		assert.Equal(t, 2, f.rec.count("csm.reload"))
	})
	t.Run("cancellation during verification preserves the repair attempt", func(t *testing.T) {
		f := newFixture(t)
		f.csm.enf = []CSMEnforcement{drifted}
		f.a.csmRetry.delay = time.Minute
		s, err := Validate(snapReq(t, 1), tSelf)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- (&run{a: f.a, ctx: ctx, s: s}).firewall() }()
		require.Eventually(t, func() bool { return f.rec.count("csm.verify") > 0 }, time.Second, time.Millisecond)
		cancel()
		assert.ErrorIs(t, <-done, context.Canceled)
		assert.Zero(t, f.rec.count("csm.reload"))
	})
	t.Run("reload fails", func(t *testing.T) {
		f := newFixture(t)
		f.csm.enf = []CSMEnforcement{drifted}
		f.csm.reloadErr = errors.New("csm restart failed")
		resp := f.apply(snapReq(t, 1))
		assert.Equal(t, stFailed, resp.GetState())
		assert.Contains(t, resp.GetReason(), "csm restart failed")
	})
	t.Run("config problem", func(t *testing.T) {
		f := newFixture(t)
		f.csm.enf = []CSMEnforcement{{Reasons: []string{"port 853 open to everyone"}}}
		f.apply(snapReq(t, 1))
		assert.Zero(t, f.rec.count("csm.reload"))
	})
	t.Run("apply already reloaded", func(t *testing.T) {
		f := newFixture(t)
		f.csm.changed = true
		f.csm.enf = []CSMEnforcement{drifted}
		f.apply(snapReq(t, 1))
		assert.Zero(t, f.rec.count("csm.reload"))
	})
}

func TestPeersWithoutLocalAddressesAreBlocked(t *testing.T) {
	f := newFixture(t)
	s, err := Validate(snapReq(t, 1), tSelf)
	require.NoError(t, err)
	s.LocalAddrs = nil
	r := &run{a: f.a, ctx: context.Background(), s: s, gen: 1}
	err = r.firewall()
	var blocked *blockedError
	require.ErrorAs(t, err, &blocked)
	assert.Contains(t, blocked.Error(), "no local transfer address")
	assert.Empty(t, f.rec.list(), "CSM is neither applied nor verified")
}

func TestMissingPrerequisitesBlockBeforeKnot(t *testing.T) {
	f := newFixture(t)
	f.prereq = Prerequisites{KnotVersion: "3.3.9", Missing: []string{"knot >= 3.4 required", "no transfer identity"}}
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stBlocked, resp.GetState())
	assert.Contains(t, resp.GetReason(), "knot >= 3.4 required")
	assert.Equal(t, []string{"csm.apply"}, f.rec.list(), "no Knot call; the firewall only narrows")
	assert.Empty(t, f.csm.peers, "nothing was admitted before, so nothing is now")
	assert.Equal(t, nodeBlocked, f.identity().GetState())
	_, err := f.a.PrimaryTemplate()
	assert.ErrorIs(t, err, ErrPolicyUnverified, "tenant provisioning retries instead of binding the default template")

	// Firewall drift is repairable: a disabled CSM firewall does not gate
	// the apply, CSM verification reports it.
	f.prereq = readyPrereq()
	f.prereq.CSMFirewallActive = false
	f.prereq.Missing = []string{missingFirewallDisabled}
	f.csm.enf = []CSMEnforcement{{Reasons: []string{"csm firewall not active"}}, {Reasons: []string{"csm firewall not active"}}, {OK: true}}
	resp = f.apply(snapReq(t, 1))
	assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Equal(t, nodeDegraded, f.identity().GetState(), "a firewall prerequisite still missing is reported")
}

// The first prerequisite probe after an agent start may still be running
// when the heartbeat asks. An enrolled node then reports CONFIGURING, never
// BLOCKED for a check that has not finished.
func TestPendingPrerequisitesAreNotBlocking(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	f.pmu.Lock()
	f.prereq = Prerequisites{Pending: true, Missing: []string{"prerequisite check pending"}}
	f.pmu.Unlock()
	id := f.identity()
	assert.Equal(t, nodeConfiguringState, id.GetState(), id.GetReason())
	assert.Equal(t, "prerequisite check pending", id.GetReason())

	// After a restart the node is already verifying; it stays so.
	f.newApplier()
	id = f.identity()
	assert.Equal(t, nodeConfiguringState, id.GetState(), id.GetReason())
	assert.Equal(t, "verifying dns cluster state", id.GetReason())
}

// A stopped CSM is a DNS cluster health error while the node admits peers:
// the node turns DEGRADED naming CSM and stops vouching for readiness until
// a verify pass has CSM running and its 853 rules verified again.
func TestStoppedCSMDegradesUntilVerified(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	require.Equal(t, nodeReady, f.identity().GetState())

	f.csm.setActive(false)
	id := f.identity()
	assert.Equal(t, nodeDegraded, id.GetState())
	assert.Equal(t, "csm service not active", id.GetReason())
	_, _, _, err := f.a.PublisherAddrs()
	require.Error(t, err, "issuance fails closed while CSM is down")

	// Started again by hand: still DEGRADED until the rules are verified.
	f.csm.setActive(true)
	assert.Equal(t, nodeDegraded, f.identity().GetState())

	// The verify pass repairs (restarts) CSM and checks the rules.
	f.csm.setActive(false)
	f.csm.mu.Lock()
	f.csm.changed = true
	f.csm.mu.Unlock()
	f.a.verifyNow()
	f.waitIdle()
	f.csm.setActive(true)
	id = f.identity()
	assert.Equal(t, nodeReady, id.GetState(), id.GetReason())
	_, _, _, err = f.a.PublisherAddrs()
	require.NoError(t, err)

	// A restart that fails keeps the node DEGRADED.
	f.csm.setActive(false)
	f.csm.mu.Lock()
	f.csm.applyErr = errors.New("csm: restart service: exit status 1")
	f.csm.mu.Unlock()
	f.a.verifyNow()
	f.waitIdle()
	id = f.identity()
	assert.Equal(t, nodeDegraded, id.GetState())
	assert.Contains(t, id.GetReason(), "csm: restart service")
}

// Without peers CSM enforces nothing for the cluster, and a check that could
// not run says nothing about CSM.
func TestCSMActivityIgnoredWithoutPeersOrAnswer(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	f.csm.mu.Lock()
	f.csm.activeErr = errors.New("context deadline exceeded")
	f.csm.mu.Unlock()
	f.csm.setActive(false)
	assert.Equal(t, nodeReady, f.identity().GetState())

	f.csm.mu.Lock()
	f.csm.activeErr = nil
	f.csm.mu.Unlock()
	require.NoError(t, f.store.SetCSMPeers(nil))
	assert.Equal(t, nodeReady, f.identity().GetState())
}

func TestUnownedObjectBlocks(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"unowned object", fmt.Errorf("apply dns cluster: %w: key[phc-00000000000040008000000000000009-g1]", ErrUnownedObject), "key[phc-00000000000040008000000000000009-g1]"},
		{"extended default template", fmt.Errorf("apply dns cluster: %w: dnssec-signing", ErrDefaultTemplate), "dnssec-signing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.knot.applyErr = tc.err
			resp := f.apply(snapReq(t, 1))
			assert.Equal(t, stBlocked, resp.GetState())
			assert.Contains(t, resp.GetReason(), tc.want)
			assert.Equal(t, nodeBlocked, f.identity().GetState())
			_, err := f.a.PrimaryTemplate()
			assert.ErrorIs(t, err, ErrPolicyUnverified, "no tenant zone is bound meanwhile")
		})
	}
}

func conflictsOf(n int) []Conflict {
	out := make([]Conflict, n)
	for i := range out {
		out[i] = Conflict{Zone: fmt.Sprintf("z%04d.example", i), Reason: ConflictLocalPrimary}
	}
	return out
}

func TestConflictsArePagedByResult(t *testing.T) {
	f := newFixture(t)
	f.knot.conflicts = conflictsOf(1200)
	resp := f.apply(snapReq(t, 1))
	require.Equal(t, stConflicts, resp.GetState())
	assert.Equal(t, uint32(1200), resp.GetConflictCount())
	assert.Len(t, resp.GetConflicts(), 500)
	require.NotEmpty(t, resp.GetNextCursor())

	var sizes []int
	var zones []string
	cursor := ""
	for {
		page, err := f.result(1, cursor)
		require.NoError(t, err)
		sizes = append(sizes, len(page.GetConflicts()))
		for _, c := range page.GetConflicts() {
			zones = append(zones, c.GetZone())
		}
		cursor = page.GetNextCursor()
		if cursor == "" {
			break
		}
	}
	assert.Equal(t, []int{500, 500, 200}, sizes)
	assert.Len(t, zones, 1200)
	assert.True(t, slices.IsSorted(zones))
	assert.Equal(t, len(zones), len(slices.Compact(slices.Clone(zones))))

	id := f.identity()
	assert.Equal(t, nodeDegraded, id.GetState(), "a conflict is never full convergence")
	_, _, _, err := f.a.PublisherAddrs()
	assert.Error(t, err)
}

func TestResultCursorValidation(t *testing.T) {
	f := newFixture(t)
	f.knot.conflicts = conflictsOf(600)
	resp := f.apply(snapReq(t, 1))
	cursor := resp.GetNextCursor()
	require.NotEmpty(t, cursor)

	tampered := []byte(cursor)
	tampered[3] ^= 0x01
	_, err := f.result(1, string(tampered))
	assert.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	_, err = f.result(1, "not a cursor")
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = f.result(1, cursor+"A")
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = f.result(0, "")
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = f.result(7, "")
	assert.Equal(t, codes.NotFound, status.Code(err))

	// A changed result list invalidates its cursors rather than mixing pages.
	f.listener.verifyErr = errors.New("knotd does not listen on 192.0.2.1@853")
	f.a.verifyNow()
	f.waitIdle()
	_, err = f.result(1, cursor)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	page, err := f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stFailed, page.GetState())

	// A cursor never crosses generations.
	f.listener.verifyErr = nil
	f.knot.conflicts = conflictsOf(600)
	resp = f.apply(snapReq(t, 2))
	require.Equal(t, stConflicts, resp.GetState())
	_, err = f.result(2, cursor)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestResultResponseByteCap(t *testing.T) {
	f := newFixture(t)
	f.a.respCap = 4096
	f.knot.conflicts = conflictsOf(300)
	resp := f.apply(snapReq(t, 1))
	require.Equal(t, stConflicts, resp.GetState())
	assert.LessOrEqual(t, proto.Size(resp), 4096)
	assert.Less(t, len(resp.GetConflicts()), 300)
	total := len(resp.GetConflicts())
	for cursor := resp.GetNextCursor(); cursor != ""; {
		page, err := f.result(1, cursor)
		require.NoError(t, err)
		assert.LessOrEqual(t, proto.Size(page), 4096)
		require.NotEmpty(t, page.GetConflicts(), "every page makes progress")
		total += len(page.GetConflicts())
		cursor = page.GetNextCursor()
	}
	assert.Equal(t, 300, total)
}

func TestReasonsAreBoundedASCII(t *testing.T) {
	f := newFixture(t)
	f.knot.applyErr = errors.New("knot said \x00\xff" + strings.Repeat("x", 5000))
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stFailed, resp.GetState())
	assert.LessOrEqual(t, len(resp.GetReason()), 1024)
	for _, b := range []byte(resp.GetReason()) {
		assert.True(t, b >= 0x20 && b < 0x7f, "byte %#x", b)
	}
}

func TestOversizedRequestIsRejectedUnstored(t *testing.T) {
	f := newFixture(t)
	req := snapReq(t, 1, func(r *agentv1.ApplyDNSClusterRequest) {
		label := strings.Repeat("a", 60)
		for i := 0; len(r.Secondaries)*260 < MaxSnapshotBytes+1024; i++ {
			name := fmt.Sprintf("%s.%s.%s.%s.z%06d.example", label, label, label, label[:50], i)
			r.Secondaries = append(r.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: name, PrimaryNodeId: tPri})
		}
	})
	require.Greater(t, proto.Size(req), MaxSnapshotBytes)
	_, err := f.a.Apply(context.Background(), req)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	gen, _, err := f.store.HighWater()
	require.NoError(t, err)
	assert.Zero(t, gen)
	assert.Empty(t, f.rec.list())

	bad := snapReq(t, 1)
	bad.NodeId = tPub
	sealReq(t, bad)
	_, err = f.a.Apply(context.Background(), bad)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = f.a.Apply(context.Background(), nil)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestDeadlineReturnsInProgressAndWorkerFinishes(t *testing.T) {
	f := newFixture(t)
	f.knot.gate = make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	resp, err := f.a.Apply(ctx, snapReq(t, 1))
	require.NoError(t, err)
	assert.Equal(t, stProgress, resp.GetState())
	assert.NoError(t, ctx.Err(), "the reply leaves before the caller's deadline")

	res, err := f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stProgress, res.GetState())
	assert.Equal(t, panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_CONFIGURING, f.identity().GetState())

	close(f.knot.gate)
	f.waitIdle()
	res, err = f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState(), res.GetReason())
}

func count(list []string, want string) int {
	n := 0
	for _, s := range list {
		if s == want {
			n++
		}
	}
	return n
}

// A verification pass probes each peer once: an unreachable peer fails it
// quickly instead of holding the single worker through every retry.
func TestVerifyPassProbesOnce(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	f.rec.reset()
	f.probe.failures = 1 // an apply pass would retry this away
	f.a.verifyNow()
	f.waitIdle()
	assert.Equal(t, 1, count(f.rec.list(), "probe.peers"))
	assert.Equal(t, nodeDegraded, f.identity().GetState())
	res, err := f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stFailed, res.GetState())
	assert.Contains(t, res.GetReason(), "peer listener not reachable")
}

// A newer generation, such as the one removing a dead peer, does not wait
// for a verification pass of the older one: it cancels the pass and runs.
func TestNewerGenerationCancelsVerifyPass(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	hang := make(chan struct{})
	f.probe.mu.Lock()
	f.probe.hang = hang
	f.probe.mu.Unlock()
	f.a.verifyNow()
	<-hang

	resp, err := f.a.Apply(context.Background(), snapReq(t, 2, withoutSecondary))
	require.NoError(t, err)
	assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Equal(t, uint64(2), resp.GetGeneration())
	assert.Equal(t, nodeReady, f.identity().GetState())
}

// An apply pass of an older generation is not cancelled: the newer one
// still gets Aborted while it runs.
func TestNewerGenerationWaitsForApplyPass(t *testing.T) {
	f := newFixture(t)
	hang := make(chan struct{})
	f.probe.mu.Lock()
	f.probe.hang = hang
	f.probe.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	resp, err := f.a.Apply(ctx, snapReq(t, 1))
	require.NoError(t, err)
	require.Equal(t, stProgress, resp.GetState())
	<-hang
	_, err = f.a.Apply(context.Background(), snapReq(t, 2))
	assert.Equal(t, codes.Aborted, status.Code(err))
	f.a.shutdown()
}

// An accepted generation keeps applying whatever the caller's deadline, so
// a reply that comes after it says so rather than failing the call.
func TestAcceptedGenerationPastDeadlineReportsProgress(t *testing.T) {
	f := newFixture(t)
	f.knot.gate = make(chan struct{})
	req := snapReq(t, 1)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	// Exercise both the initial acceptance and callers joining the same job.
	for range 50 {
		resp, err := f.a.Apply(ctx, req)
		require.NoError(t, err)
		require.Equal(t, req.Generation, resp.GetGeneration())
		require.Equal(t, stProgress, resp.GetState())
	}
	close(f.knot.gate)
	f.waitIdle()
	res, err := f.result(req.Generation, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState())
	assert.Equal(t, 1, f.rec.count("knot.apply"))
}

func TestCancelAcceptedGenerationWait(t *testing.T) {
	f := newFixture(t)
	f.knot.gate = make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.onPrereq = cancel // The worker has accepted the generation.
	resp, err := f.a.Apply(ctx, snapReq(t, 1))
	assert.Equal(t, codes.Canceled, status.Code(err))
	assert.Nil(t, resp)

	close(f.knot.gate)
	f.waitIdle()
	res, err := f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState())
}

func TestAwaitCompletedGenerationPastDeadline(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for _, state := range []agentv1.DNSClusterApplyState{stApplied, stFailed, stBlocked} {
		t.Run(state.String(), func(t *testing.T) {
			// A failure to persist the result can leave this as the only reply.
			j := &job{gen: 1, done: make(chan struct{}), resp: &agentv1.ApplyDNSClusterResponse{Generation: 1, State: state}}
			close(j.done)
			for range 50 {
				resp, err := f.a.await(ctx, j)
				require.NoError(t, err)
				require.Equal(t, state, resp.GetState())
			}
		})
	}
}

// A primary role being withdrawn leaves tenant provisioning waiting from
// the moment the generation is accepted, not only once its pass reaches
// the policy step: phc-primary may already be on its way out.
func TestNewGenerationUnverifiesPrimaryTemplateAtOnce(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	tmpl, err := f.a.PrimaryTemplate()
	require.NoError(t, err)
	require.Equal(t, PrimaryTemplate, tmpl)

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.pmu.Lock()
	f.onPrereq = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	f.pmu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	resp, err := f.a.Apply(ctx, snapReq(t, 2, func(r *agentv1.ApplyDNSClusterRequest) {
		r.Primary, r.TsigKeys, r.Peers = nil, r.TsigKeys[1:], r.Peers[1:]
	}))
	require.NoError(t, err)
	require.Equal(t, stProgress, resp.GetState())
	<-entered
	_, err = f.a.PrimaryTemplate()
	assert.ErrorIs(t, err, ErrPolicyUnverified, "no zone binds to phc-primary before the pass")
	close(release)
	f.waitIdle()
	tmpl, err = f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Empty(t, tmpl)
}

// Without its state key an enrolled node reports the same reason to ACME as
// to the heartbeat, and every cluster check fails closed.
func TestEnrolledWithoutStoreIsBlocked(t *testing.T) {
	a := NewApplier(nil, nil, nil, nil, nil, nil, func(context.Context) Prerequisites { return readyPrereq() }, tSelf, quietLog).
		WithEnrollmentReader(func() (bool, error) { return true, nil })
	t.Cleanup(a.shutdown)
	id := a.Identity(context.Background())
	assert.Equal(t, nodeBlocked, id.GetState())
	assert.Equal(t, errStateUnavailable.Error(), id.GetReason())
	_, _, _, err := a.PublisherAddrs()
	require.Error(t, err)
	assert.Equal(t, id.GetReason(), err.Error(), "ACME refuses with the heartbeat's reason")
	_, err = a.PrimaryTemplate()
	assert.Error(t, err)
	_, err = a.IsManaged("tenant.example")
	assert.Error(t, err)
	assert.Error(t, a.Resume(context.Background()))
}

func TestConcurrentGenerations(t *testing.T) {
	f := newFixture(t)
	f.knot.gate = make(chan struct{})
	f.knot.started = make(chan struct{})
	req := snapReq(t, 1)

	var wg sync.WaitGroup
	results := make([]*agentv1.ApplyDNSClusterResponse, 2)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := f.a.Apply(context.Background(), req)
			assert.NoError(t, err)
			results[i] = resp
		}()
	}
	<-f.knot.started

	_, err := f.a.Apply(context.Background(), snapReq(t, 2))
	assert.Equal(t, codes.Aborted, status.Code(err), "a newer generation waits for the running one")
	j, err := f.store.Journal(1)
	require.NoError(t, err, "the newer generation did not replace the journal")
	assert.Equal(t, uint64(1), j.Generation)

	other := snapReq(t, 1, withoutSecondary)
	_, err = f.a.Apply(context.Background(), other)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "same generation, other content")

	close(f.knot.gate)
	wg.Wait()
	for _, r := range results {
		require.NotNil(t, r)
		assert.Equal(t, stApplied, r.GetState())
	}
	assert.Equal(t, 1, f.rec.count("knot.apply"), "the retry joined the running job")

	resp := f.apply(snapReq(t, 2))
	assert.Equal(t, stApplied, resp.GetState())
	_, err = f.a.Apply(context.Background(), req)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "an older generation is refused")
}

func TestCrashAfterEachPhaseResumes(t *testing.T) {
	for _, step := range []Step{StepPolicy, StepFirewall, StepListener, StepCleanup} {
		t.Run(fmt.Sprintf("step%d", step), func(t *testing.T) {
			f := newFixture(t)
			f.a.st = &failingStore{Store: f.store, failStep: step}
			resp := f.apply(snapReq(t, 1))
			assert.Equal(t, stFailed, resp.GetState())
			assert.Contains(t, resp.GetReason(), "record")
			assert.NotEqual(t, nodeReady, f.identity().GetState())

			f.newApplier()
			require.NoError(t, f.a.Resume(context.Background()))
			f.waitIdle()
			res, err := f.result(1, "")
			require.NoError(t, err)
			assert.Equal(t, stApplied, res.GetState(), res.GetReason())
			assert.Equal(t, nodeReady, f.identity().GetState())
			assert.Equal(t, 1, f.rec.count("knot.finalize"))
		})
	}
	t.Run("applied", func(t *testing.T) {
		f := newFixture(t)
		f.a.st = &failingStore{Store: f.store, failApplied: true}
		resp := f.apply(snapReq(t, 1))
		assert.Equal(t, stFailed, resp.GetState(), "a failed state write is never reported as success")
		applied, err := f.store.Applied()
		require.NoError(t, err)
		assert.Zero(t, applied.Generation)
		assert.NotEqual(t, nodeReady, f.identity().GetState())
		_, _, _, err = f.a.PublisherAddrs()
		assert.Error(t, err)

		resp = f.apply(snapReq(t, 1))
		assert.Equal(t, stApplied, resp.GetState(), "the same generation is retried")
	})
}

func TestMissingListenerFails(t *testing.T) {
	f := newFixture(t)
	f.listener.verifyErr = errors.New("cert-key is - (no TLS listener)")
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stFailed, resp.GetState())
	assert.Contains(t, resp.GetReason(), "no TLS listener")
	assert.NotContains(t, f.rec.list(), "probe.peers")
	assert.Equal(t, 2, f.rec.count("listener.verify"), "verification is retried")
	assert.Equal(t, 1, f.rec.count("listener.ensure"))
	assert.Equal(t, nodeDegraded, f.identity().GetState())
}

func TestPeerProbesRetryWithoutRestartingTheListener(t *testing.T) {
	f := newFixture(t)
	f.probe.failures = 2
	resp := f.apply(snapReq(t, 1))
	assert.Equal(t, stApplied, resp.GetState(), "the peer listener came up during the retries")
	assert.Equal(t, 3, f.rec.count("probe.peers"))
	assert.Equal(t, 1, f.rec.count("listener.ensure"))

	g := newFixture(t)
	g.probe.err = errors.New("peer 192.0.2.10: certificate public key does not match a pin")
	resp = g.apply(snapReq(t, 1))
	assert.Equal(t, stFailed, resp.GetState())
	assert.Contains(t, resp.GetReason(), "does not match a pin")
	assert.Equal(t, 3, g.rec.count("probe.peers"))
	assert.Equal(t, 1, g.rec.count("listener.ensure"))
	assert.NotContains(t, g.rec.list(), "knot.finalize")
}

// Several unreachable peer addresses are listed in the reason with a plain
// separator, each naming the peer and address.
func TestPeerProbeFailuresReadable(t *testing.T) {
	f := newFixture(t)
	f.probe.err = errors.Join(
		fmt.Errorf("peer %s at 192.0.2.10: dial tcp 192.0.2.10:853: i/o timeout", tPub),
		fmt.Errorf("peer %s at 192.0.2.20: dial tcp 192.0.2.20:853: i/o timeout", tPri),
	)
	resp := f.apply(snapReq(t, 1))
	require.Equal(t, stFailed, resp.GetState())
	assert.Contains(t, resp.GetReason(), "probe dns cluster peers: peer "+tPub+" at 192.0.2.10: dial tcp 192.0.2.10:853: i/o timeout; peer "+
		tPri+" at 192.0.2.20: dial tcp 192.0.2.20:853: i/o timeout")
	assert.NotContains(t, resp.GetReason(), "?")
	assert.Equal(t, resp.GetReason(), f.identity().GetReason())
}

func TestSanitizeText(t *testing.T) {
	for name, tc := range map[string]struct {
		in    string
		limit int
		want  string
	}{
		"printable":          {in: "peer a: refused", limit: 64, want: "peer a: refused"},
		"joined":             {in: "a: x\nb: y", limit: 64, want: "a: x; b: y"},
		"control":            {in: "a\tb\x00c\xffd", limit: 64, want: "a?b?c?d"},
		"cut":                {in: "abcdef", limit: 4, want: "abcd"},
		"separator at limit": {in: "abc\nd", limit: 4, want: "abc;"},
	} {
		t.Run(name, func(t *testing.T) {
			got := sanitizeText(tc.in, tc.limit)
			assert.Equal(t, tc.want, got)
			assert.LessOrEqual(t, len(got), tc.limit)
		})
	}
}

func TestPeriodicVerification(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())

	f.listener.verifyErr = errors.New("knotd does not listen on 192.0.2.1@853")
	f.a.verifyNow()
	f.waitIdle()
	id := f.identity()
	assert.Equal(t, nodeDegraded, id.GetState())
	assert.Contains(t, id.GetReason(), "192.0.2.1@853")
	_, _, _, err := f.a.PublisherAddrs()
	assert.Error(t, err, "issuance is blocked while degraded")
	applied, err := f.store.Applied()
	require.NoError(t, err)
	assert.Equal(t, uint64(1), applied.Generation, "the applied generation stays")

	// Knot policy drift: repaired, and READY again only after every check.
	f.listener.verifyErr = nil
	f.knot.changed = true
	f.rec.reset()
	f.a.verifyNow()
	f.waitIdle()
	assert.Equal(t, []string{"knot.apply", "csm.apply", "csm.verify", "listener.ensure", "listener.verify", "probe.peers", "knot.finalize"}, f.rec.list())
	assert.Equal(t, nodeReady, f.identity().GetState())
	_, _, clustered, err := f.a.PublisherAddrs()
	require.NoError(t, err)
	assert.True(t, clustered)
	res, err := f.result(1, "")
	require.NoError(t, err)
	assert.Equal(t, stApplied, res.GetState())

	// A clean pass does not rewrite the result, so cursors stay valid.
	before, err := f.store.Result(1)
	require.NoError(t, err)
	f.knot.changed = false
	f.a.verifyNow()
	f.waitIdle()
	after, err := f.store.Result(1)
	require.NoError(t, err)
	assert.Equal(t, before.Revision, after.Revision)
}

func TestDriftMarksDegradedWhileRepairing(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	f.csm.changed = true
	f.listener.verifyErr = errors.New("still restarting")
	f.a.verifyNow()
	f.waitIdle()
	id := f.identity()
	assert.Equal(t, nodeDegraded, id.GetState())
}

func TestCancelToEmptySnapshot(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	f.rec.reset()

	resp := f.apply(emptyReq(t, 2))
	assert.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	assert.Equal(t, []string{"knot.apply", "csm.apply", "listener.ensure", "listener.verify", "knot.purge " + tSecZone, "knot.finalize"}, f.rec.list())
	assert.Empty(t, f.csm.peers, "CSM access is revoked")
	assert.Empty(t, f.listener.local, "the listener is withdrawn")

	id := f.identity()
	assert.Equal(t, nodeStandalone, id.GetState())
	assert.Empty(t, id.GetTlsListenAddresses())
	tmpl, err := f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Empty(t, tmpl)
	gen, addrs, clustered, err := f.a.PublisherAddrs()
	require.NoError(t, err)
	assert.Zero(t, gen, "drained: standalone like a never-enrolled node")
	assert.Empty(t, addrs)
	assert.False(t, clustered)
	enrolled, err := ReadEnrolled(f.db)
	require.NoError(t, err)
	assert.False(t, enrolled, "a complete withdrawal ends the enrollment")

	// Drained: a restart leaves the node standalone and nothing re-verifies.
	f.newApplier()
	require.NoError(t, f.a.Resume(context.Background()))
	f.a.verifyNow()
	f.waitIdle()
	assert.Empty(t, f.rec.list())
	assert.Equal(t, nodeStandalone, f.identity().GetState())

	// A later participating snapshot enrolls the node again.
	require.Equal(t, stApplied, f.apply(snapReq(t, 3)).GetState())
	assert.True(t, f.store.Enrolled())
}

// The enrollment ends only once nothing of the cluster is left: an owned
// Knot object, a listener value or an admitted peer keeps it, and so does a
// withdrawal that did not complete.
func TestPartialWithdrawalKeepsEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		state agentv1.DNSClusterApplyState
	}{
		{"an owned object stays", func(f *fixture) {
			o, err := f.store.Owned()
			require.NoError(t, err)
			o.Objects = append(o.Objects, "acl[phc-xfr-0000000000004000800000000000000a]")
			require.NoError(t, f.store.SetOwned(o))
		}, stFailed},
		{"a listener value stays", func(f *fixture) {
			o, err := f.store.Owned()
			require.NoError(t, err)
			o.Listen = []string{"192.0.2.1@853"}
			require.NoError(t, f.store.SetOwned(o))
		}, stFailed},
		{"enrollment write fails", func(f *fixture) {
			f.a.st = &failingStore{Store: f.store, failEnrollment: true}
		}, stFailed},
		{"the purge fails", func(f *fixture) { f.knot.purgeErr = errors.New("purge failed") }, stFailed},
		{"csm keeps the peers", func(f *fixture) { f.csm.applyErr = errors.New("csm reload failed") }, stFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
			tc.setup(f)
			resp := f.apply(emptyReq(t, 2))
			assert.Equal(t, tc.state, resp.GetState(), resp.GetReason())
			enrolled, err := ReadEnrolled(f.db)
			require.NoError(t, err)
			assert.True(t, enrolled)
			assert.Equal(t, nodeDegraded, f.identity().GetState())
			_, _, _, err = f.a.PublisherAddrs()
			require.Error(t, err)

			// Once the obstruction is gone, retrying the same generation
			// must finish the drain instead of returning cached success.
			f.knot.purgeErr, f.csm.applyErr = nil, nil
			require.NoError(t, f.store.SetOwned(OwnedObjects{}))
			retry := f.apply(emptyReq(t, 2))
			require.Equal(t, stApplied, retry.GetState(), retry.GetReason())
			assert.False(t, f.store.Enrolled())
			assert.Equal(t, nodeStandalone, f.identity().GetState())
		})
	}
}

func TestNeverEnrolledNodeStaysStandalone(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, f.a.Resume(context.Background()))
	f.waitIdle()
	assert.Empty(t, f.rec.list())
	id := f.identity()
	assert.Equal(t, nodeStandalone, id.GetState())
	tmpl, err := f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Empty(t, tmpl)
	gen, addrs, clustered, err := f.a.PublisherAddrs()
	require.NoError(t, err)
	assert.Zero(t, gen)
	assert.Nil(t, addrs)
	assert.False(t, clustered)
	managed, err := f.a.IsManaged("tenant.example")
	require.NoError(t, err)
	assert.False(t, managed)

	f.a.verifyNow()
	f.waitIdle()
	assert.Empty(t, f.rec.list(), "periodic verification leaves a standalone node alone")

	// An empty snapshot on a never-enrolled node touches nothing.
	resp := f.apply(emptyReq(t, 1))
	assert.Equal(t, stApplied, resp.GetState())
	assert.Empty(t, f.rec.list(), "no listener, CSM or Knot call")
	assert.Equal(t, nodeStandalone, f.identity().GetState())

	f.prereq = Prerequisites{Missing: []string{"knot >= 3.4 required"}}
	assert.Equal(t, nodeMissing, f.identity().GetState())
}

func TestEnrolledNodeWithCorruptDesiredFailsClosed(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	require.NoError(t, f.db.Set(bucket, keyDesired, []byte("corrupt")))

	f.newApplier()
	_, _, _, err := f.a.PublisherAddrs()
	assert.Error(t, err, "unverified after a restart")
	assert.Error(t, f.a.Resume(context.Background()))
	f.waitIdle()
	_, _, _, err = f.a.PublisherAddrs()
	assert.Error(t, err)
	_, err = f.a.PrimaryTemplate()
	assert.Error(t, err)
	assert.Equal(t, nodeBlocked, f.identity().GetState())
	assert.Empty(t, f.rec.list())
}

func TestPrimaryTemplateWaitsForVerifiedPolicy(t *testing.T) {
	f := newFixture(t)
	f.knot.gate = make(chan struct{})
	f.knot.started = make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = f.a.Apply(context.Background(), snapReq(t, 1))
	}()
	<-f.knot.started
	_, err := f.a.PrimaryTemplate()
	assert.ErrorIs(t, err, ErrPolicyUnverified)
	close(f.knot.gate)
	<-done
	tmpl, err := f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Equal(t, PrimaryTemplate, tmpl)

	// Restart: the policy is unverified until Resume re-checks it.
	f.newApplier()
	_, err = f.a.PrimaryTemplate()
	assert.ErrorIs(t, err, ErrPolicyUnverified)
	require.NoError(t, f.a.Resume(context.Background()))
	f.waitIdle()
	tmpl, err = f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Equal(t, PrimaryTemplate, tmpl)

	// Without a primary role the template is no longer offered.
	resp := f.apply(snapReq(t, 2, func(r *agentv1.ApplyDNSClusterRequest) {
		r.Primary = nil
		r.TsigKeys = r.TsigKeys[1:]
		r.Peers = r.Peers[1:]
		r.PublisherAddresses = []string{"192.0.2.10"}
	}))
	require.Equal(t, stApplied, resp.GetState(), resp.GetReason())
	tmpl, err = f.a.PrimaryTemplate()
	require.NoError(t, err)
	assert.Empty(t, tmpl)
}

func TestStateUnavailable(t *testing.T) {
	for _, enrolled := range []bool{false, true} {
		t.Run(fmt.Sprint("enrolled=", enrolled), func(t *testing.T) {
			rec := &recorder{}
			a := NewApplier(nil, &fakeKnot{rec: rec}, &fakeCSM{rec: rec}, &fakeListener{rec: rec}, &fakeProbe{rec: rec},
				func(context.Context) ([]string, error) { return nil, nil },
				func(context.Context) Prerequisites { return Prerequisites{Missing: []string{"no transfer identity"}} },
				tSelf, quietLog).WithEnrollmentReader(func() (bool, error) { return enrolled, nil })
			t.Cleanup(a.shutdown)

			resp, err := a.Apply(context.Background(), snapReq(t, 1))
			require.NoError(t, err)
			assert.Equal(t, stBlocked, resp.GetState())
			assert.Contains(t, resp.GetReason(), "state key")
			_, err = a.Result(context.Background(), &agentv1.DNSClusterResultRequest{Generation: 1})
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.Empty(t, rec.list())

			id := a.Identity(context.Background())
			assert.Equal(t, nodeBlocked, id.GetState())
			assert.Contains(t, id.GetReason(), "state key")
			assert.Contains(t, id.GetReason(), "no transfer identity", "prerequisite reasons are reported too")

			tmpl, tErr := a.PrimaryTemplate()
			_, _, clustered, pErr := a.PublisherAddrs()
			_, mErr := a.IsSecondary("example.com")
			if enrolled {
				assert.Error(t, tErr)
				assert.Error(t, pErr)
				assert.Error(t, mErr)
				assert.Error(t, a.Resume(context.Background()))
			} else {
				assert.NoError(t, tErr)
				assert.Empty(t, tmpl)
				assert.NoError(t, pErr)
				assert.False(t, clustered)
				assert.NoError(t, mErr)
				assert.NoError(t, a.Resume(context.Background()))
			}
		})
	}
}

func TestOwnershipView(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	require.NoError(t, f.store.SetOwned(OwnedObjects{
		ObjectSet: ObjectSet{PrimaryZones: []string{"tenant.example"}, SecondaryZones: []string{tSecZone}},
		Pending:   ObjectSet{PrimaryZones: []string{"new.example"}, SecondaryZones: []string{"coming.example"}},
		Purging:   []string{"leaving.example"},
	}))
	for zone, want := range map[string][2]bool{
		"tenant.example":  {true, false},
		"New.Example.":    {true, false},
		tSecZone:          {false, true},
		"coming.example":  {false, true},
		"leaving.example": {false, true},
		"other.example":   {false, false},
	} {
		managed, err := f.a.IsManaged(zone)
		require.NoError(t, err)
		secondary, err := f.a.IsSecondary(zone)
		require.NoError(t, err)
		assert.Equal(t, want, [2]bool{managed, secondary}, zone)
	}
	require.NoError(t, f.db.Set(bucket, keyOwned, []byte("{}")))
	_, err := f.a.IsSecondary(tSecZone)
	assert.Error(t, err, "unreadable ownership fails closed")
}

func TestRunStopsWorkers(t *testing.T) {
	f := newFixture(t)
	f.knot.gate = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.a.Run(ctx) }()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	resp, err := f.a.Apply(ctx2, snapReq(t, 1))
	require.NoError(t, err)
	assert.Equal(t, stProgress, resp.GetState())
	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not join its worker")
	}
	_, err = f.a.Apply(context.Background(), snapReq(t, 1))
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestDriftAfterACleanPassIsReported(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	for range 2 {
		f.a.verifyNow()
		f.waitIdle()
		require.Equal(t, nodeReady, f.identity().GetState(), "clean passes")
	}

	// A later pass finds Knot drift. Until the whole pass re-verifies, the
	// node is DEGRADED and issuance waits.
	f.knot.mu.Lock()
	f.knot.changed = true
	f.knot.mu.Unlock()
	gate, entered := make(chan struct{}), make(chan struct{})
	f.listener.mu.Lock()
	f.listener.gate, f.listener.entered = gate, entered
	f.listener.mu.Unlock()
	f.a.verifyNow()
	<-entered
	id := f.identity()
	assert.Equal(t, nodeDegraded, id.GetState())
	assert.Contains(t, id.GetReason(), "knot cluster policy had drifted")
	_, _, _, err := f.a.PublisherAddrs()
	assert.Error(t, err)
	close(gate)
	f.waitIdle()
	assert.Equal(t, nodeReady, f.identity().GetState())
	_, _, clustered, err := f.a.PublisherAddrs()
	require.NoError(t, err)
	assert.True(t, clustered)
	j, err := f.store.Journal(1)
	require.NoError(t, err)
	assert.Equal(t, StepComplete, j.Step, "a verification pass ends with a complete journal")
}

func TestPolicyFailureReadsBackEffectivePolicy(t *testing.T) {
	for _, tc := range []struct{ effective, want string }{
		{"old", "effective knot policy is old"},
		{"new", "effective knot policy is new"},
		{"unreadable", "effective knot policy is unknown: conf-read remote failed"},
	} {
		t.Run(tc.effective, func(t *testing.T) {
			f := newFixture(t)
			require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
			f.knot.applyErr = errors.New("conf-commit failed")
			f.knot.effective = tc.effective
			f.rec.reset()

			// Generation 2 removes the upstream peer at 192.0.2.20.
			resp := f.apply(snapReq(t, 2, withoutSecondary))
			assert.Equal(t, stFailed, resp.GetState())
			assert.True(t, strings.HasPrefix(resp.GetReason(), tc.want), "the effective policy leads the reason: %s", resp.GetReason())
			assert.Contains(t, resp.GetReason(), "conf-commit failed")
			if tc.effective != "new" {
				assert.Contains(t, resp.GetReason(), "removed peers may keep knot transfer access")
			}
			assert.Contains(t, resp.GetReason(), firewallRestricted)
			assert.Equal(t, []string{"knot.apply", "knot.policy-check", "csm.apply"}, f.rec.list())
			assert.Equal(t, addrs("192.0.2.10"), f.csm.peers, "the removed peer loses 853; nobody new is admitted")
			assertCSMPeers(t, f, "192.0.2.10")
			id := f.identity()
			assert.Equal(t, nodeDegraded, id.GetState())
			assert.Contains(t, id.GetReason(), tc.want)
			_, _, _, err := f.a.PublisherAddrs()
			assert.Error(t, err, "issuance stays blocked")
		})
	}
	t.Run("nothing applied yet", func(t *testing.T) {
		f := newFixture(t)
		f.knot.applyErr = errors.New("conf-commit failed")
		resp := f.apply(snapReq(t, 1))
		assert.Equal(t, stFailed, resp.GetState())
		assert.True(t, strings.HasPrefix(resp.GetReason(), "effective knot policy is old"))
		assert.Equal(t, []string{"knot.apply", "knot.policy-check", "csm.apply"}, f.rec.list())
		assert.Empty(t, f.csm.peers, "no peer is admitted before the policy is in force")
	})
	t.Run("a long knot cause keeps the firewall note", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		f.knot.applyErr = errors.New("conf-commit failed: " + strings.Repeat("x", 2*maxReasonBytes))
		resp := f.apply(snapReq(t, 2, withoutSecondary))
		assert.Equal(t, stFailed, resp.GetState())
		assert.Len(t, resp.GetReason(), maxReasonBytes)
		assert.True(t, strings.HasPrefix(resp.GetReason(), "effective knot policy is old"))
		assert.Contains(t, resp.GetReason(), firewallRestricted, "the narrowing outcome survives the cut")
	})
	t.Run("csm restriction fails", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		f.knot.applyErr = errors.New("conf-commit failed")
		f.csm.applyErr = errors.New("csm reload failed")
		resp := f.apply(snapReq(t, 2, withoutSecondary))
		assert.Equal(t, stFailed, resp.GetState())
		assert.Contains(t, resp.GetReason(), "restricting the dns peer firewall failed: csm reload failed")
		assert.Equal(t, nodeDegraded, f.identity().GetState())
		assertCSMPeers(t, f, "192.0.2.10", "192.0.2.20")
	})
}

const firewallRestricted = "dns peer firewall restricted to peers of this generation"

func addrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func assertCSMPeers(t *testing.T, f *fixture, want ...string) {
	t.Helper()
	got, err := f.store.CSMPeers()
	require.NoError(t, err)
	if len(want) == 0 {
		assert.Empty(t, got, "recorded firewall peers")
		return
	}
	assert.Equal(t, addrs(want...), got, "recorded firewall peers")
}

// withNewPeer adds peer N at 192.0.2.30 as a second publisher.
func withNewPeer(r *agentv1.ApplyDNSClusterRequest) {
	const n = "00000000-0000-4000-8000-00000000000c"
	r.Peers = append(r.Peers, &agentv1.DNSClusterPeer{NodeId: n, Addresses: []string{"192.0.2.30"}, Pins: [][]byte{bytes32(0x40)}})
	r.Primary.PublisherNodeIds = append(r.Primary.PublisherNodeIds, n)
}

func TestFailedPassesNeverLeaveDroppedPeersAdmitted(t *testing.T) {
	t.Run("peer admitted by a failed later generation", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		// Generation 2 admits N through Knot and CSM, then its listener fails.
		f.listener.verifyErr = errors.New("knotd does not listen on 192.0.2.1@853")
		require.Equal(t, stFailed, f.apply(snapReq(t, 2, withNewPeer)).GetState())
		assertCSMPeers(t, f, "192.0.2.10", "192.0.2.20", "192.0.2.30")
		// Generation 3 drops N and its Knot apply fails.
		f.listener.verifyErr = nil
		f.knot.applyErr = errors.New("conf-commit failed")
		f.rec.reset()
		resp := f.apply(snapReq(t, 3))
		assert.Equal(t, stFailed, resp.GetState())
		assert.Contains(t, resp.GetReason(), "removed peers may keep knot transfer access")
		assert.Equal(t, addrs("192.0.2.10", "192.0.2.20"), f.csm.peers, "N loses 853")
		assertCSMPeers(t, f, "192.0.2.10", "192.0.2.20")
	})
	t.Run("applied snapshot discarded", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		require.NoError(t, f.db.Transact(DiscardSecrets))
		_, err := f.store.AppliedSnapshot()
		require.ErrorIs(t, err, ErrSnapshotMissing)
		f.knot.applyErr = errors.New("conf-commit failed")
		resp := f.apply(snapReq(t, 2, withoutSecondary))
		assert.Equal(t, stFailed, resp.GetState())
		assert.Equal(t, addrs("192.0.2.10"), f.csm.peers)
	})
	t.Run("unowned object", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		f.knot.applyErr = fmt.Errorf("apply dns cluster: %w: key[phc-00000000000040008000000000000009-g1]", ErrUnownedObject)
		f.rec.reset()
		resp := f.apply(snapReq(t, 2, withoutSecondary))
		assert.Equal(t, stBlocked, resp.GetState())
		assert.Contains(t, resp.GetReason(), "key[phc-00000000000040008000000000000009-g1]")
		assert.Contains(t, resp.GetReason(), firewallRestricted)
		assert.Equal(t, []string{"knot.apply", "csm.apply"}, f.rec.list())
		assert.Equal(t, addrs("192.0.2.10"), f.csm.peers)
	})
	t.Run("prerequisites missing", func(t *testing.T) {
		f := newFixture(t)
		require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
		f.prereq = Prerequisites{KnotVersion: "3.5.10", Missing: []string{"no transfer identity"}}
		f.rec.reset()
		resp := f.apply(snapReq(t, 2, withoutSecondary))
		assert.Equal(t, stBlocked, resp.GetState())
		assert.Contains(t, resp.GetReason(), "no transfer identity")
		assert.Contains(t, resp.GetReason(), firewallRestricted)
		assert.Equal(t, []string{"csm.apply"}, f.rec.list(), "no Knot change, but the dropped peer is revoked")
		assert.Equal(t, addrs("192.0.2.10"), f.csm.peers)
		assertCSMPeers(t, f, "192.0.2.10")
	})
}

func TestOperatorListenerBlocks(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"operator value", fmt.Errorf("ensure dns transfer listener: %w: 198.51.100.5@853", ErrOperatorListener), "198.51.100.5@853"},
		{"sockets wrong after the restart", fmt.Errorf("ensure dns transfer listener: %w: unexpected listener on 0.0.0.0:853", ErrListenerMismatch), "0.0.0.0:853"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.listener.ensureErr = tc.err
			resp := f.apply(snapReq(t, 1))
			assert.Equal(t, stBlocked, resp.GetState())
			assert.Contains(t, resp.GetReason(), tc.want)
			assert.Equal(t, nodeBlocked, f.identity().GetState())
		})
	}
}

// A firewall step that finds the peer record unreadable leaves it so: had
// it recorded this generation's peers before a failed CSM apply, a later
// narrowing would trust that record although CSM's real set is unknown.
func TestUnreadableFirewallRecordStaysUnreadableOnFailedApply(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	require.NoError(t, f.db.Set(bucket, keyCSMPeers, []byte("{}")))
	f.csm.applyErr = errors.New("csm reload failed")
	require.Equal(t, stFailed, f.apply(snapReq(t, 2)).GetState())
	_, err := f.store.CSMPeers()
	require.Error(t, err, "no superset was recorded over the unknown set")

	f.csm.applyErr = nil
	f.knot.applyErr = errors.New("conf-commit failed")
	require.Equal(t, stFailed, f.apply(snapReq(t, 3, withoutSecondary)).GetState())
	assert.Empty(t, f.csm.peers, "admitted peers unknown: the narrowing keeps none")
	assertCSMPeers(t, f)
}

func TestUnreadableFirewallRecordNarrowsToNone(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	require.NoError(t, f.db.Set(bucket, keyCSMPeers, []byte("{}")))
	f.knot.applyErr = errors.New("conf-commit failed")
	resp := f.apply(snapReq(t, 2, withoutSecondary))
	assert.Equal(t, stFailed, resp.GetState())
	assert.Empty(t, f.csm.peers, "admitted peers unknown: none kept")
	assertCSMPeers(t, f)

	// A later successful pass replaces the record.
	f.knot.applyErr = nil
	require.NoError(t, f.db.Set(bucket, keyCSMPeers, []byte("{}")))
	require.Equal(t, stApplied, f.apply(snapReq(t, 3)).GetState())
	assertCSMPeers(t, f, "192.0.2.10", "192.0.2.20")
}

func TestPolicySetupFailuresRevokeRemovedPeers(t *testing.T) {
	for _, failure := range []string{"progress", "enrollment", "tenants", "ownership", "checkpoint"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
			switch failure {
			case "progress":
				f.a.st = &failingStore{Store: f.store, failResult: true}
			case "enrollment":
				f.a.readEnrolled = func() (bool, error) { return false, errInjected }
			case "tenants":
				f.a.tenants = func(context.Context) ([]string, error) { return nil, errInjected }
			case "ownership":
				require.NoError(t, f.db.Set(bucket, keyOwned, []byte("{}")))
			case "checkpoint":
				f.a.st = &failingStore{Store: f.store, failStep: StepPolicy}
			}
			req, wantState := snapReq(t, 2, withoutSecondary), stFailed
			wantPeers := []string{"192.0.2.10"}
			if failure == "enrollment" {
				req, wantState, wantPeers = emptyReq(t, 2), stBlocked, nil
			}
			resp := f.apply(req)
			require.Equal(t, wantState, resp.GetState())
			assert.Contains(t, resp.GetReason(), firewallRestricted)
			assert.Equal(t, addrs(wantPeers...), f.csm.peers)
			assertCSMPeers(t, f, wantPeers...)
		})
	}
}

type cancellationCSM struct {
	*fakeCSM
	ctxErr  error
	bounded bool
}

func (c *cancellationCSM) Apply(ctx context.Context, peers []netip.Addr) (bool, error) {
	c.ctxErr = ctx.Err()
	_, c.bounded = ctx.Deadline()
	if c.ctxErr != nil {
		return false, c.ctxErr
	}
	return c.fakeCSM.Apply(ctx, peers)
}

func TestFirewallRestrictionSurvivesCancellation(t *testing.T) {
	f := newFixture(t)
	require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
	s, err := Validate(snapReq(t, 2, withoutSecondary), tSelf)
	require.NoError(t, err)
	c := &cancellationCSM{fakeCSM: f.csm}
	f.a.csm = c
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &run{a: f.a, ctx: ctx, s: s}
	_, note := r.restrictFirewall()
	assert.Equal(t, firewallRestricted, note)
	assert.NoError(t, c.ctxErr)
	assert.True(t, c.bounded, "cleanup must have its own deadline")
	assertCSMPeers(t, f, "192.0.2.10")
}

// A tenant may acquire Knot's configuration lock immediately after the
// cluster commit releases it, before policy() publishes the new template.
// Its template read must not recreate a binding the withdrawal just removed.
type templateReadingKnot struct {
	KnotCluster
	read func()
}

func (k templateReadingKnot) ApplyCluster(ctx context.Context, s *Snapshot, tenants []string, owned OwnedObjects) (ClusterKnotResult, OwnedObjects, error) {
	result, next, err := k.KnotCluster.ApplyCluster(ctx, s, tenants, owned)
	k.read()
	return result, next, err
}

func TestPrimaryTemplateBlocksBindingsAcrossPolicyCommit(t *testing.T) {
	for _, withdrawal := range []bool{false, true} {
		t.Run(fmt.Sprint("withdrawal=", withdrawal), func(t *testing.T) {
			f := newFixture(t)
			require.Equal(t, stApplied, f.apply(snapReq(t, 1)).GetState())
			var duringErr error
			f.a.knot = templateReadingKnot{KnotCluster: f.knot, read: func() {
				_, duringErr = f.a.PrimaryTemplate()
			}}
			req := snapReq(t, 2)
			if withdrawal {
				req = emptyReq(t, 2)
			}
			require.Equal(t, stApplied, f.apply(req).GetState())
			assert.ErrorIs(t, duringErr, ErrPolicyUnverified)
			tmpl, err := f.a.PrimaryTemplate()
			require.NoError(t, err)
			if withdrawal {
				assert.Empty(t, tmpl)
			} else {
				assert.Equal(t, PrimaryTemplate, tmpl)
			}
		})
	}
}

func TestEmptySnapshotProgressFailureLeavesStandaloneHostAlone(t *testing.T) {
	f := newFixture(t)
	f.a.st = &failingStore{Store: f.store, failResult: true}
	resp := f.apply(emptyReq(t, 1))
	require.Equal(t, stFailed, resp.GetState())
	assert.Empty(t, f.rec.list(), "a never-enrolled node has no firewall access to revoke")
}
