package dnscluster

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
)

// KnotCluster converges this node's Knot configuration on a snapshot. The
// Knot provisioner implements it and records ownership itself; owned must
// equal the durable inventory.
// ClusterPolicyApplied only reads: it reports whether Knot's effective
// configuration already matches s, for use after ApplyCluster failed.
type KnotCluster interface {
	ApplyCluster(ctx context.Context, s *Snapshot, managedPrimaries []string, owned OwnedObjects) (ClusterKnotResult, OwnedObjects, error)
	ClusterPolicyApplied(ctx context.Context, s *Snapshot, managedPrimaries []string) (bool, error)
	FinalizeCluster(ctx context.Context, s *Snapshot, owned OwnedObjects) error
	PurgeSecondary(ctx context.Context, zone string, owned OwnedObjects) error
	RefreshZone(ctx context.Context, zone string) error
}

// CSMCluster installs and verifies the CSM rules that admit DNS peers, and
// only them, on TCP 853. Verify must run after Apply returns. Reload
// reinstalls the rules even when Apply finds them unchanged. Active reports
// whether the CSM service runs; an error means it could not be checked.
type CSMCluster interface {
	Apply(ctx context.Context, peers []netip.Addr) (bool, error)
	Reload(ctx context.Context, peers []netip.Addr) error
	Verify(ctx context.Context, peers, local []netip.Addr) (CSMEnforcement, error)
	Active(ctx context.Context) (bool, error)
}

// ListenerRestarter manages Knot's transfer listener on TCP 853.
// EnsureListener sets it to exactly the local addresses (none removes it)
// and restarts Knot once per committed value; sockets that still do not
// match return ErrListenerMismatch, which blocks. VerifyListener checks the
// running listener and its key.
type ListenerRestarter interface {
	EnsureListener(ctx context.Context, local []netip.Addr) (changed bool, err error)
	VerifyListener(ctx context.Context, local []netip.Addr) error
}

// ClusterProber checks pinned TLS connectivity to every peer address this
// node can reach. It does not need the peers to be READY.
type ClusterProber interface {
	VerifyPeers(ctx context.Context, s *Snapshot) error
}

// ErrPolicyUnverified means the node has a primary role whose Knot policy is
// not verified yet. Tenant provisioning retries rather than binding a new
// zone to the default template.
var ErrPolicyUnverified = errors.New("dns cluster primary policy is not verified yet; retry")

var errStateUnavailable = errors.New("dns cluster state unavailable: the agent cannot read its state key")

const (
	applyTimeout     = 5 * time.Minute
	verifyInterval   = 5 * time.Minute
	maxPageConflicts = 500
	maxReasonBytes   = 1024
	maxZoneBytes     = 253
	replyMargin      = 2 * time.Second

	cursorPayload = 20 // generation, revision, offset
	cursorMAC     = 16
)

// cursorFieldBytes is the encoded size of a next_cursor field.
var cursorFieldBytes = protowire.SizeTag(8) + protowire.SizeBytes(base64.RawURLEncoding.EncodedLen(cursorPayload+cursorMAC))

// applierStore is the part of *Store the applier uses.
type applierStore interface {
	Accept(req *agentv1.ApplyDNSClusterRequest) (AcceptResult, error)
	HighWater() (uint64, [32]byte, error)
	Desired() (*agentv1.ApplyDNSClusterRequest, error)
	Applied() (AppliedRecord, error)
	CSMPeers() ([]netip.Addr, error)
	SetCSMPeers(peers []netip.Addr) error
	Result(gen uint64) (AppliedRecord, error)
	SetResult(gen uint64, resp *agentv1.ApplyDNSClusterResponse) error
	MarkApplied(gen uint64, resp *agentv1.ApplyDNSClusterResponse) error
	MarkStep(gen uint64, step Step) error
	MarkZoneCleanup(gen uint64, zone string) error
	Journal(gen uint64) (JournalRecord, error)
	Owned() (OwnedObjects, error)
	EndEnrollment() (bool, error)
}

type retryPolicy struct {
	attempts int
	delay    time.Duration
}

func (p retryPolicy) do(ctx context.Context, fn func() error) error {
	var err error
	for i := range max(p.attempts, 1) {
		if i > 0 && p.delay > 0 {
			t := time.NewTimer(p.delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return err
			case <-t.C:
			}
		}
		if err = fn(); err == nil {
			return nil
		}
	}
	return err
}

// nodeView is the node's cluster state as last verified. It is replaced,
// never changed in place, so readers holding Knot's configuration lock can
// load it without taking another lock.
type nodeView struct {
	err         error // enrollment or cluster state unreadable: fail closed
	enrolled    bool
	state       panelv1.DNSClusterNodeState
	reason      string
	verified    uint64 // generation whose last full verification passed
	template    string
	templateErr error
	listen      []netip.Addr
	warnings    []string
	pubGen      uint64
	publishers  []netip.Addr
}

type job struct {
	gen       uint64
	digest    [32]byte
	done      chan struct{}
	cancel    context.CancelFunc
	verifying atomic.Bool // the pass re-verifies an applied generation
	resp      *agentv1.ApplyDNSClusterResponse
	stored    bool
}

// Applier applies DNS cluster snapshots for this node, one generation at a
// time, and reports the node's cluster state. It implements
// server.ClusterApplier.
type Applier struct {
	st           applierStore // nil when the state key is unavailable
	readEnrolled func() (bool, error)
	knot         KnotCluster
	csm          CSMCluster
	// csmDriftReloaded is set by the reload a live-rule drift triggered
	// and cleared by the next verification CSM passes.
	csmDriftReloaded atomic.Bool
	listener         ListenerRestarter
	probe            ClusterProber
	tenants          func(ctx context.Context) ([]string, error)
	prereq           func(ctx context.Context) Prerequisites
	self             string
	log              *slog.Logger

	csmRetry, listenRetry, probeRetry retryPolicy
	respCap                           int
	interval                          time.Duration
	cursorKey                         [32]byte

	mu      sync.Mutex // guards running and closed; serializes Accept
	running *job
	closed  bool
	base    context.Context
	stop    context.CancelFunc
	wg      sync.WaitGroup

	vmu  sync.Mutex // serializes view updates
	view atomic.Pointer[nodeView]
}

// NewApplier builds the applier. store is nil when the state key is
// unavailable; then WithEnrollmentReader must tell an enrolled node (fail
// closed) from a never-enrolled one (standalone). tenants lists this node's
// tenant primary zones; prereq returns the cached prerequisite probe.
func NewApplier(store *Store, knot KnotCluster, csm CSMCluster, listener ListenerRestarter, probe ClusterProber,
	tenants func(ctx context.Context) ([]string, error), prereq func(ctx context.Context) Prerequisites,
	selfNodeID string, log *slog.Logger) *Applier {
	if log == nil {
		log = slog.Default()
	}
	a := &Applier{
		knot: knot, csm: csm, listener: listener, probe: probe, tenants: tenants, prereq: prereq, self: selfNodeID, log: log,
		csmRetry:    retryPolicy{attempts: 5, delay: 2 * time.Second},
		listenRetry: retryPolicy{attempts: 10, delay: time.Second},
		probeRetry:  retryPolicy{attempts: 24, delay: 5 * time.Second},
		respCap:     MaxSnapshotBytes,
		interval:    verifyInterval,
	}
	if store != nil {
		a.st = store
		a.readEnrolled = func() (bool, error) { return ReadEnrolled(store.db) }
	}
	if _, err := rand.Read(a.cursorKey[:]); err != nil {
		// crypto/rand does not fail on supported platforms.
		panic(fmt.Sprintf("dns cluster cursor key: %v", err))
	}
	a.base, a.stop = context.WithCancel(context.Background())
	a.view.Store(a.startView())
	return a
}

// WithEnrollmentReader sets how the applier reads the enrollment marker
// when it has no store, normally dnscluster.ReadEnrolled on the state
// database. Call it before first use.
func (a *Applier) WithEnrollmentReader(read func() (bool, error)) *Applier {
	a.readEnrolled = read
	a.view.Store(a.startView())
	return a
}

func (a *Applier) startView() *nodeView {
	if a.readEnrolled == nil {
		return &nodeView{err: errStateUnavailable, state: nodeBlockedState, reason: errStateUnavailable.Error()}
	}
	enrolled, err := a.readEnrolled()
	switch {
	case err != nil:
		return &nodeView{err: err, state: nodeBlockedState, reason: "dns cluster state unreadable"}
	case !enrolled:
		return &nodeView{state: nodeStandaloneState}
	case a.st == nil:
		return &nodeView{err: errStateUnavailable, enrolled: true, state: nodeBlockedState, reason: errStateUnavailable.Error()}
	}
	return &nodeView{enrolled: true, state: nodeConfiguringState, reason: "verifying dns cluster state", templateErr: ErrPolicyUnverified}
}

const (
	nodeStandaloneState  = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_STANDALONE
	nodeMissingState     = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_PREREQUISITES_MISSING
	nodeConfiguringState = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_CONFIGURING
	nodeReadyState       = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_READY
	nodeDegradedState    = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_DEGRADED
	nodeBlockedState     = panelv1.DNSClusterNodeState_DNS_CLUSTER_NODE_STATE_BLOCKED

	applyApplied    = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED
	applyConflicts  = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED_WITH_CONFLICTS
	applyInProgress = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_IN_PROGRESS
	applyFailed     = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_FAILED
	applyBlocked    = agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_BLOCKED
)

func (a *Applier) updateView(fn func(v *nodeView)) {
	a.vmu.Lock()
	defer a.vmu.Unlock()
	v := *a.view.Load()
	fn(&v)
	a.view.Store(&v)
}

// Apply validates and accepts a snapshot, then applies it on the node's
// worker. A reply that would miss the caller's deadline is IN_PROGRESS
// while the worker continues.
func (a *Applier) Apply(ctx context.Context, req *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "dns cluster snapshot is missing")
	}
	s, err := Validate(req, a.self)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, sanitizeText(err.Error(), maxReasonBytes))
	}
	if a.st == nil {
		return &agentv1.ApplyDNSClusterResponse{Generation: s.Generation, State: applyBlocked, Reason: errStateUnavailable.Error()}, nil
	}

	a.mu.Lock()
	for {
		if a.closed {
			a.mu.Unlock()
			return nil, status.Error(codes.Unavailable, "dns cluster applier is stopping")
		}
		j := a.running
		if j == nil || j.gen > s.Generation {
			break
		}
		if j.gen == s.Generation && j.digest == s.Digest {
			a.mu.Unlock()
			return a.await(ctx, j)
		}
		if j.gen == s.Generation {
			break // Accept rejects the other digest
		}
		if !j.verifying.Load() {
			a.mu.Unlock()
			return nil, status.Errorf(codes.Aborted, "dns cluster generation %d is still being applied; retry", j.gen)
		}
		// A verification pass of an older generation must not hold up the
		// newer one, which may remove the peer it waits on. Narrowing in the
		// canceled pass survives the cancellation.
		j.cancel()
		a.mu.Unlock()
		select {
		case <-j.done:
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		a.mu.Lock()
	}
	res, err := a.st.Accept(req)
	if err != nil {
		a.mu.Unlock()
		return nil, acceptStatus(err)
	}
	a.accepted(s, participating(req), res == AcceptNew)
	if res == AcceptRetry {
		if resp, ok := a.verifiedSuccess(s.Generation); ok {
			a.mu.Unlock()
			return resp, nil
		}
	}
	j := a.startLocked(s.Generation, s.Digest)
	a.mu.Unlock()
	return a.await(ctx, j)
}

func acceptStatus(err error) error {
	msg := sanitizeText(err.Error(), maxReasonBytes)
	switch {
	case errors.Is(err, ErrStaleGeneration), errors.Is(err, ErrDigestMismatch):
		return status.Error(codes.FailedPrecondition, msg)
	case errors.Is(err, ErrInvalidSnapshot):
		return status.Error(codes.InvalidArgument, msg)
	}
	return status.Error(codes.Unavailable, msg)
}

// accepted records a newly accepted or retried generation in the view. A
// first primary role leaves provisioning waiting until its policy is
// verified, and so does any new generation while phc-primary is published:
// it may withdraw the role, and nothing may bind to it meanwhile.
func (a *Applier) accepted(s *Snapshot, part, fresh bool) {
	a.updateView(func(v *nodeView) {
		if part {
			v.enrolled = true
		}
		if !v.enrolled || v.err != nil {
			return
		}
		if s.Generation != v.verified && (v.state == nodeReadyState || v.state == nodeStandaloneState) {
			v.state, v.reason = nodeConfiguringState, fmt.Sprintf("applying dns cluster generation %d", s.Generation)
		}
		if s.Primary != nil && v.template == "" || fresh && v.template != "" {
			v.templateErr = ErrPolicyUnverified
		}
	})
}

// verifiedSuccess returns the stored result of gen when it was applied and
// its verification still holds.
func (a *Applier) verifiedSuccess(gen uint64) (*agentv1.ApplyDNSClusterResponse, bool) {
	v := a.view.Load()
	if v.err != nil || v.verified != gen || (v.state != nodeReadyState && v.state != nodeStandaloneState) {
		return nil, false
	}
	rec, err := a.st.Result(gen)
	if err != nil || rec.Response.GetState() != applyApplied {
		return nil, false
	}
	return a.page(rec, 0), true
}

func (a *Applier) startLocked(gen uint64, digest [32]byte) *job {
	ctx, cancel := context.WithTimeout(a.base, applyTimeout)
	j := &job{gen: gen, digest: digest, done: make(chan struct{}), cancel: cancel}
	a.running = j
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer cancel()
		resp, stored := a.execute(ctx, j)
		a.mu.Lock()
		j.resp, j.stored = resp, stored
		a.running = nil
		a.mu.Unlock()
		close(j.done)
	}()
	return j
}

func (a *Applier) await(ctx context.Context, j *job) (*agentv1.ApplyDNSClusterResponse, error) {
	var timeout <-chan time.Time
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		t := time.NewTimer(remaining - min(remaining/10, replyMargin))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-j.done:
	case <-timeout:
	case <-ctx.Done():
	}
	// A deadline and completion can both be ready. Prefer the worker's
	// result, which may be the only copy if persistence failed.
	select {
	case <-j.done:
	default:
		// The worker continues independently. Only a deadline (or its
		// reply margin) counts as progress. Preserve explicit cancellation.
		if err := ctx.Err(); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return nil, status.FromContextError(err).Err()
		}
		return &agentv1.ApplyDNSClusterResponse{Generation: j.gen, State: applyInProgress}, nil
	}
	if j.stored {
		if rec, err := a.st.Result(j.gen); err == nil {
			return a.page(rec, 0), nil
		}
	}
	// Not recorded: answer with what the worker returned, first page only.
	resp := proto.CloneOf(j.resp)
	if len(resp.Conflicts) > maxPageConflicts {
		resp.Conflicts = resp.Conflicts[:maxPageConflicts]
	}
	return resp, nil
}

// Resume restarts work on the accepted generation after an agent start. It
// returns an error when an enrolled node cannot read its cluster state.
func (a *Applier) Resume(context.Context) error {
	if a.st == nil {
		if v := a.view.Load(); v.err != nil || v.enrolled {
			return errStateUnavailable
		}
		return nil
	}
	gen, _, err := a.st.HighWater()
	if err != nil {
		a.unreadable(err)
		return fmt.Errorf("resume dns cluster: %w", err)
	}
	if gen == 0 {
		return nil
	}
	req, err := a.st.Desired()
	if err == nil && req == nil {
		err = errors.New("accepted snapshot is missing")
	}
	if err != nil {
		a.unreadable(err)
		return fmt.Errorf("resume dns cluster generation %d: %w", gen, err)
	}
	enrolled, err := a.readEnrolled()
	if err != nil {
		a.unreadable(err)
		return fmt.Errorf("resume dns cluster: %w", err)
	}
	if !enrolled && !participating(req) {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.running != nil {
		return nil
	}
	// Apply may have accepted and finished a newer generation since the
	// read above; start whatever is accepted now, as verifyNow does.
	gen, digest, err := a.st.HighWater()
	if err != nil {
		a.unreadable(err)
		return fmt.Errorf("resume dns cluster: %w", err)
	}
	a.startLocked(gen, digest)
	return nil
}

func (a *Applier) unreadable(err error) {
	reason := sanitizeText("dns cluster state unreadable: "+err.Error(), maxReasonBytes)
	a.updateView(func(v *nodeView) {
		v.err, v.state, v.reason, v.verified = err, nodeBlockedState, reason, 0
	})
	a.log.Error("dns cluster state unreadable", "error", err)
}

// Run verifies the applied state every five minutes and repairs drift
// under the same generation, until ctx ends. It then stops the worker and
// waits for it, so register it as an agent worker.
func (a *Applier) Run(ctx context.Context) error {
	defer a.shutdown()
	t := time.NewTicker(a.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			a.verifyNow()
		}
	}
}

func (a *Applier) shutdown() {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	a.stop()
	a.wg.Wait()
}

// verifyNow starts a same-generation pass on an enrolled node unless one is
// running.
func (a *Applier) verifyNow() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.running != nil || a.st == nil {
		return
	}
	if v := a.view.Load(); v.err == nil && !v.enrolled {
		return
	}
	gen, digest, err := a.st.HighWater()
	if err != nil {
		a.unreadable(err)
		return
	}
	if gen > 0 {
		a.startLocked(gen, digest)
	}
}

// blockedError fails an apply as BLOCKED rather than FAILED: something the
// node cannot change by retrying blocks it.
type blockedError struct{ reason string }

func (e *blockedError) Error() string { return e.reason }

// run is one pass over a generation.
type run struct {
	a           *Applier
	ctx         context.Context
	s           *Snapshot
	gen         uint64
	part        bool // the snapshot gives this node a cluster role
	verifying   bool // the generation was applied; this pass re-verifies it
	managed     map[string]bool
	res         ClusterKnotResult
	warnings    []string
	failedZones int
}

func (a *Applier) execute(ctx context.Context, j *job) (*agentv1.ApplyDNSClusterResponse, bool) {
	gen := j.gen
	req, err := a.st.Desired()
	if err == nil && req.GetGeneration() > gen {
		// A newer generation was accepted after this pass started: its own
		// pass applies it. This one changes nothing and records nothing.
		return &agentv1.ApplyDNSClusterResponse{Generation: gen, State: applyFailed,
			Reason: fmt.Sprintf("dns cluster generation %d was superseded by %d", gen, req.GetGeneration())}, false
	}
	if err == nil && (req == nil || req.GetGeneration() != gen) {
		err = fmt.Errorf("accepted snapshot is not generation %d", gen)
	}
	var s *Snapshot
	if err == nil {
		s, err = Validate(req, a.self)
	}
	if err == nil {
		_, err = a.st.Journal(gen)
	}
	var applied, prev AppliedRecord
	if err == nil {
		applied, err = a.st.Applied()
	}
	if err == nil {
		if prev, err = a.st.Result(gen); errors.Is(err, ErrResultNotFound) {
			err = nil
		}
	}
	if err != nil {
		a.unreadable(err)
		return a.fail(gen, nil, &blockedError{"dns cluster state unreadable: " + err.Error()})
	}
	// Once a generation was applied, every later pass over it re-verifies
	// it, whatever its journal or last result says.
	r := &run{a: a, ctx: ctx, s: s, gen: gen, part: participating(req), verifying: applied.Generation == gen}
	j.verifying.Store(r.verifying)
	if !isApplied(prev.Response) {
		if err := a.st.SetResult(gen, &agentv1.ApplyDNSClusterResponse{Generation: gen, State: applyInProgress}); err != nil {
			return r.failBeforeFirewall(fmt.Errorf("record dns cluster progress: %w", err))
		}
	}
	if !r.part {
		enrolled, err := a.readEnrolled()
		if err != nil {
			a.unreadable(err)
			return r.failBeforeFirewall(&blockedError{"dns cluster enrollment unreadable: " + err.Error()})
		}
		if !enrolled {
			// Never enrolled: nothing to withdraw and no listener to open.
			return r.complete()
		}
	} else if missing := blockingMissing(a.prereq(ctx)); len(missing) > 0 {
		return r.failBeforeFirewall(&blockedError{"dns cluster prerequisites missing: " + strings.Join(missing, "; ")})
	}
	for _, step := range []func() error{r.policy, r.firewall, r.listener, r.cleanup} {
		if err := step(); err != nil {
			return a.fail(gen, r, err)
		}
	}
	return r.complete()
}

// failBeforeFirewall revokes peers even when setup fails before policy().
// The snapshot is already validated and accepted at these call sites.
func (r *run) failBeforeFirewall(cause error) (*agentv1.ApplyDNSClusterResponse, bool) {
	if v := r.a.view.Load(); !r.part && !v.enrolled && v.err == nil {
		// An empty snapshot cannot enroll a standalone host. A failed
		// progress write must not start managing its firewall.
		return r.a.fail(r.gen, r, cause)
	}
	_, note := r.restrictFirewall()
	return r.a.fail(r.gen, r, fmt.Errorf("%w; %s", cause, note))
}

func isApplied(resp *agentv1.ApplyDNSClusterResponse) bool {
	return resp.GetState() == applyApplied || resp.GetState() == applyConflicts
}

// blockingMissing returns the missing prerequisites that stop a mutation.
// CSM firewall state is enforcement the apply verifies and repairs, so it
// never blocks one.
func blockingMissing(p Prerequisites) []string {
	var out []string
	for _, m := range p.Missing {
		if m != missingFirewallUnreadable && m != missingFirewallDisabled {
			out = append(out, m)
		}
	}
	if len(out) == 0 && (!KnotVersionAtLeast(p.KnotVersion, 3, 4) || !p.KnotTLS || len(p.Pin) != 32 || !p.CSMTCPInAllow) {
		out = append(out, "prerequisites not met")
	}
	return out
}

func (r *run) mark(step Step) error {
	if err := r.a.st.MarkStep(r.gen, step); err != nil {
		return fmt.Errorf("record dns cluster progress: %w", err)
	}
	return nil
}

// drift reports that a verification pass found a difference to repair.
// The node stays DEGRADED until the whole pass completes.
func (r *run) drift(what string) {
	if !r.verifying {
		return
	}
	r.a.updateView(func(v *nodeView) {
		v.state, v.reason, v.verified = nodeDegradedState, what+"; repairing", 0
	})
	r.a.log.Warn("dns cluster drift detected", "generation", r.gen, "what", what)
}

// policy is step 3: restrictive Knot policy, with revoked peers detached.
func (r *run) policy() (err error) {
	// A tenant can acquire Knot's lock between ApplyCluster's commit and
	// publication below. Refuse bindings throughout that gap, including
	// withdrawal, so no writer restores the previous primary template.
	r.a.updateView(func(v *nodeView) { v.templateErr = ErrPolicyUnverified })
	// Even failures before ApplyCluster or after its commit must revoke
	// removed peers. The narrowing note precedes the cause, which can be
	// long, so the 1024-byte reason keeps it.
	narrowed := false
	defer func() {
		if err != nil && !narrowed {
			_, note := r.restrictFirewall()
			err = fmt.Errorf("%s; %w", note, err)
		}
	}()
	tenants, err := r.a.tenants(r.ctx)
	if err != nil {
		return fmt.Errorf("list tenant zones: %w", err)
	}
	r.managed = make(map[string]bool, len(tenants))
	for _, z := range tenants {
		r.managed[normalizeZone(z)] = true
	}
	owned, err := r.a.st.Owned()
	if err != nil {
		return fmt.Errorf("read dns cluster ownership: %w", err)
	}
	res, _, err := r.a.knot.ApplyCluster(r.ctx, r.s, tenants, owned)
	if errors.Is(err, ErrUnownedObject) || errors.Is(err, ErrDefaultTemplate) {
		return &blockedError{err.Error()}
	}
	if err != nil {
		narrowed = true
		return r.policyFailed(tenants, err)
	}
	r.res = res
	if res.Changed {
		r.drift("knot cluster policy had drifted")
	}
	tmpl := ""
	if r.s.Primary != nil {
		tmpl = PrimaryTemplate
	}
	r.a.updateView(func(v *nodeView) { v.template, v.templateErr = tmpl, nil })
	return r.mark(StepPolicy)
}

// policyFailed reports a failed Knot apply with the effective policy read
// back, since a failed commit or reload proves nothing about what Knot now
// enforces, then narrows the firewall to this generation's peers. The pass
// fails, so the node stays DEGRADED and issuance waits. The effective
// policy leads the reason, which is cut at 1024 bytes, and the narrowing
// outcome precedes the Knot cause.
func (r *run) policyFailed(tenants []string, cause error) error {
	applied, effErr := r.a.knot.ClusterPolicyApplied(r.ctx, r.s, tenants)
	var notes []string
	switch {
	case effErr != nil:
		notes = append(notes, "effective knot policy is unknown: "+effErr.Error())
	case applied:
		notes = append(notes, "effective knot policy is new")
	default:
		notes = append(notes, "effective knot policy is old")
	}
	if !applied {
		notes = append(notes, "removed peers may keep knot transfer access")
	}
	_, note := r.restrictFirewall()
	notes = append(notes, note)
	return fmt.Errorf("%s; apply knot cluster policy: %w", strings.Join(notes, "; "), cause)
}

// restrictFirewall narrows the CSM peer rules to the peers both this
// snapshot and the last recorded CSM apply admit. It only ever removes
// access, so it runs whenever a pass stops before the firewall step: repair
// is never gated on the enforcement it repairs. dropped reports peers that
// lost access; the note describes the outcome for the reason.
func (r *run) restrictFirewall() (dropped bool, note string) {
	// Revocation still runs when the failed policy exhausted its deadline.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), applyTimeout)
	defer cancel()
	last, err := r.a.st.CSMPeers()
	if err != nil {
		// Unknown admitted peers: narrow to none rather than trust any.
		last, dropped = nil, true
	}
	want := map[netip.Addr]bool{}
	for _, a := range r.peerAddrs() {
		want[a] = true
	}
	var keep []netip.Addr
	for _, a := range last {
		if want[a] {
			keep = append(keep, a)
		} else {
			dropped = true
		}
	}
	if _, err := r.a.csm.Apply(ctx, keep); err != nil {
		return dropped, "restricting the dns peer firewall failed: " + err.Error()
	}
	if err := r.a.st.SetCSMPeers(keep); err != nil {
		return dropped, "dns peer firewall restricted, but not recorded: " + err.Error()
	}
	return dropped, "dns peer firewall restricted to peers of this generation"
}

// peerAddrs returns every peer address, sorted.
func (r *run) peerAddrs() []netip.Addr {
	var out []netip.Addr
	for _, p := range r.s.Peers {
		out = append(out, p.Addrs...)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// csmTransient reports CSM reasons that can clear on their own right after
// a CSM restart.
func csmTransient(reasons []string) bool {
	for _, r := range reasons {
		if !strings.Contains(r, "unreadable") && !strings.Contains(r, "not active") {
			return false
		}
	}
	return len(reasons) > 0
}

var errCSMTransient = errors.New("csm state not settled")

// firewall is step 4: CSM peer rules, then their effective enforcement.
func (r *run) firewall() error {
	peers := r.peerAddrs()
	if len(peers) > 0 && len(r.s.LocalAddrs) == 0 {
		// Verify skips peer families without a local address; with none it
		// would check nothing.
		return &blockedError{"no local transfer address to check the peer firewall rules against"}
	}
	// Record the widened set before CSM can admit it, and the exact set once
	// it does, so the record never misses an admitted peer.
	if last, err := r.a.st.CSMPeers(); err != nil {
		// What CSM admits is unknown. Leave the record unreadable until the
		// apply below replaces it, so a narrowing after a failed apply keeps
		// no peer rather than trusting a superset written over the unknown.
		r.a.log.Warn("dns cluster firewall peer record unreadable", "error", err)
	} else if err := r.a.st.SetCSMPeers(slices.Concat(last, peers)); err != nil {
		return fmt.Errorf("record dns cluster firewall peers: %w", err)
	}
	changed, err := r.a.csm.Apply(r.ctx, peers)
	if err != nil {
		return fmt.Errorf("apply csm peer rules: %w", err)
	}
	if err := r.a.st.SetCSMPeers(peers); err != nil {
		return fmt.Errorf("record dns cluster firewall peers: %w", err)
	}
	if changed {
		r.drift("csm peer rules had drifted")
	}
	if len(peers) > 0 {
		var enf CSMEnforcement
		verify := func() error {
			err := r.a.csmRetry.do(r.ctx, func() error {
				var err error
				if enf, err = r.a.csm.Verify(r.ctx, peers, r.s.LocalAddrs); err != nil {
					return err
				}
				if !enf.OK && csmTransient(enf.Reasons) {
					return errCSMTransient
				}
				return nil
			})
			if ctxErr := r.ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err != nil && !errors.Is(err, errCSMTransient) {
				return fmt.Errorf("verify csm peer rules: %w", err)
			}
			return nil
		}
		if err := verify(); err != nil {
			return err
		}
		if !enf.OK && enf.Drifted && !changed && r.a.csmDriftReloaded.CompareAndSwap(false, true) {
			// The daemon reports the rules loaded but the live ruleset lost
			// them, so Apply saw nothing to do. One reload per drift: a
			// drift the reload does not fix waits for the operator instead
			// of restarting CSM every pass.
			r.a.log.Warn("dns cluster csm live rules drifted; reloading csm", "reasons", enf.Reasons)
			r.drift("csm live peer rules had drifted")
			if err := r.a.csm.Reload(r.ctx, peers); err != nil {
				return fmt.Errorf("reload csm peer rules: %w", err)
			}
			if err := verify(); err != nil {
				return err
			}
		}
		r.warnings = slices.Clone(enf.Warnings)
		r.a.updateView(func(v *nodeView) { v.warnings = r.warnings })
		if !enf.OK {
			reasons := enf.Reasons
			if len(reasons) == 0 {
				reasons = []string{"no reason reported"}
			}
			return errors.New("csm does not enforce the dns peer rules: " + strings.Join(reasons, "; "))
		}
		r.a.csmDriftReloaded.Store(false)
	}
	return r.mark(StepFirewall)
}

// listener is step 5: the transfer listener, its key, and pinned probes to
// every peer. Probes retry while peers bring up their own listeners; the
// listener is not restarted again for that.
func (r *run) listener() error {
	var local []netip.Addr
	if r.part {
		local = r.s.LocalAddrs
	}
	changed, err := r.a.listener.EnsureListener(r.ctx, local)
	if errors.Is(err, ErrOperatorListener) || errors.Is(err, ErrListenerMismatch) {
		return &blockedError{err.Error()}
	}
	if err != nil {
		return fmt.Errorf("configure transfer listener: %w", err)
	}
	if changed {
		r.drift("transfer listener had drifted")
	}
	if err := r.a.listenRetry.do(r.ctx, func() error { return r.a.listener.VerifyListener(r.ctx, local) }); err != nil {
		return fmt.Errorf("verify transfer listener: %w", err)
	}
	if len(r.s.Peers) > 0 {
		retry := r.a.probeRetry
		if r.verifying {
			// Peers already came up for this generation; an unreachable one
			// fails the pass at once instead of keeping the worker busy.
			retry.attempts = 1
		}
		if err := retry.do(r.ctx, func() error { return r.a.probe.VerifyPeers(r.ctx, r.s) }); err != nil {
			return fmt.Errorf("probe dns cluster peers: %w", err)
		}
	}
	r.a.updateView(func(v *nodeView) { v.listen = local })
	return r.mark(StepListener)
}

// cleanup is step 6: refresh added secondaries, purge exactly the removed
// owned ones, then remove objects no longer referenced.
func (r *run) cleanup() error {
	for _, z := range r.res.Added {
		if err := r.a.knot.RefreshZone(r.ctx, z); err != nil {
			// Knot also transfers a new secondary on its own.
			r.a.log.Warn("dns cluster secondary refresh failed", "zone", z, "error", err)
		}
	}
	var errs []error
	for _, z := range slices.Sorted(slices.Values(r.res.Removed)) {
		if r.managed[z] {
			// A tenant primary now: never purge its data.
			r.a.log.Warn("dns cluster kept a removed secondary that is a tenant zone", "zone", z)
			continue
		}
		owned, err := r.a.st.Owned()
		if err != nil {
			return fmt.Errorf("read dns cluster ownership: %w", err)
		}
		// Not owned any more: an earlier attempt purged it before its
		// checkpoint, so only the checkpoint is left.
		if slices.Contains(owned.SecondaryZones, z) {
			if err := r.a.knot.PurgeSecondary(r.ctx, z, owned); err != nil {
				errs = append(errs, err)
				r.failedZones++
				continue
			}
		}
		if err := r.a.st.MarkZoneCleanup(r.gen, z); err != nil {
			return fmt.Errorf("record dns cluster cleanup of %s: %w", z, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("purge %d removed secondary zones: %w", len(errs), errors.Join(errs...))
	}
	owned, err := r.a.st.Owned()
	if err != nil {
		return fmt.Errorf("read dns cluster ownership: %w", err)
	}
	if err := r.a.knot.FinalizeCluster(r.ctx, r.s, owned); err != nil {
		return fmt.Errorf("remove obsolete knot cluster objects: %w", err)
	}
	return r.mark(StepCleanup)
}

// complete is step 7: record the applied result and publish the new view.
func (r *run) complete() (*agentv1.ApplyDNSClusterResponse, bool) {
	a := r.a
	resp := &agentv1.ApplyDNSClusterResponse{Generation: r.gen, State: applyApplied}
	conflictZones := map[string]bool{}
	for _, c := range r.res.Conflicts {
		resp.Conflicts = append(resp.Conflicts, &agentv1.DNSClusterConflict{
			Zone: sanitizeText(c.Zone, maxZoneBytes), Reason: sanitizeText(c.Reason, maxReasonBytes),
		})
		conflictZones[c.Zone] = true
	}
	slices.SortFunc(resp.Conflicts, func(x, y *agentv1.DNSClusterConflict) int {
		if c := strings.Compare(x.GetZone(), y.GetZone()); c != 0 {
			return c
		}
		return strings.Compare(x.GetReason(), y.GetReason())
	})
	for z := range r.s.Secondaries {
		if !conflictZones[z] {
			resp.AppliedZones++
		}
	}
	resp.ConflictCount = uint32(len(resp.Conflicts)) // #nosec G115 -- bounded by the 3 MiB snapshot
	if len(resp.Conflicts) > 0 {
		resp.State = applyConflicts
		resp.Reason = fmt.Sprintf("%d zones in conflict", len(resp.Conflicts))
	}

	drained := false
	if !r.part {
		enrolled, err := a.readEnrolled()
		if err != nil {
			return a.fail(r.gen, r, fmt.Errorf("read dns cluster enrollment: %w", err))
		}
		drained = !enrolled
		if enrolled {
			if drained, err = a.st.EndEnrollment(); err != nil {
				return a.fail(r.gen, r, err)
			}
			if !drained {
				return a.fail(r.gen, r, errors.New("dns cluster withdrawal is incomplete; cluster resources remain"))
			}
		}
	}

	prev, prevErr := a.st.Result(r.gen)
	applied, appliedErr := a.st.Applied()
	if prevErr != nil || appliedErr != nil || applied.Generation != r.gen || !proto.Equal(prev.Response, resp) {
		if err := a.st.MarkApplied(r.gen, resp); err != nil {
			return a.fail(r.gen, r, fmt.Errorf("record applied dns cluster state: %w", err))
		}
	} else if err := r.mark(StepComplete); err != nil {
		return a.fail(r.gen, r, err)
	}
	a.updateView(func(v *nodeView) {
		v.err, v.warnings, v.pubGen = nil, r.warnings, r.gen
		v.enrolled = (v.enrolled || r.part) && !drained
		v.verified = 0
		switch {
		case !r.part:
			v.state, v.reason, v.listen, v.publishers, v.template, v.templateErr = nodeStandaloneState, "", nil, nil, "", nil
			v.verified = r.gen
		case len(resp.Conflicts) > 0:
			v.state, v.reason, v.publishers = nodeDegradedState, resp.Reason, r.s.PublisherAddrs
		default:
			v.state, v.reason, v.publishers = nodeReadyState, "", r.s.PublisherAddrs
			v.verified = r.gen
		}
	})
	a.log.Info("dns cluster generation applied", "generation", r.gen, "state", resp.GetState().String(), "conflicts", len(resp.Conflicts))
	return resp, true
}

// fail records a FAILED or BLOCKED result. Serving data is left as it is.
func (a *Applier) fail(gen uint64, r *run, cause error) (*agentv1.ApplyDNSClusterResponse, bool) {
	state, nodeState := applyFailed, nodeDegradedState
	var blocked *blockedError
	if errors.As(cause, &blocked) {
		state, nodeState = applyBlocked, nodeBlockedState
	}
	resp := &agentv1.ApplyDNSClusterResponse{Generation: gen, State: state, Reason: sanitizeText(cause.Error(), maxReasonBytes)}
	if r != nil {
		resp.FailedZones = uint32(r.failedZones) // #nosec G115 -- bounded by the 3 MiB snapshot
	}
	stored := true
	if err := a.st.SetResult(gen, resp); err != nil {
		stored = false
		a.log.Error("dns cluster result not recorded", "generation", gen, "error", err)
	}
	a.updateView(func(v *nodeView) {
		v.state, v.reason, v.verified = nodeState, resp.Reason, 0
	})
	a.log.Warn("dns cluster apply did not complete", "generation", gen, "state", state.String(), "reason", resp.Reason)
	return resp, stored
}

// Result returns a page of the durable result of gen.
func (a *Applier) Result(_ context.Context, req *agentv1.DNSClusterResultRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	if a.st == nil {
		return nil, status.Error(codes.Unavailable, errStateUnavailable.Error())
	}
	gen := req.GetGeneration()
	if gen == 0 {
		return nil, status.Error(codes.InvalidArgument, "generation must be greater than zero")
	}
	rec, err := a.st.Result(gen)
	if errors.Is(err, ErrResultNotFound) {
		return nil, status.Errorf(codes.NotFound, "no dns cluster result for generation %d", gen)
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, sanitizeText(err.Error(), maxReasonBytes))
	}
	offset := 0
	if req.GetCursor() != "" {
		cgen, rev, off, ok := a.decodeCursor(req.GetCursor())
		switch {
		case !ok || cgen != gen:
			return nil, status.Error(codes.InvalidArgument, "invalid dns cluster result cursor")
		case rev != rec.Revision:
			return nil, status.Error(codes.FailedPrecondition, "dns cluster result changed; restart the read")
		case off > len(rec.Response.GetConflicts()):
			return nil, status.Error(codes.InvalidArgument, "invalid dns cluster result cursor")
		}
		offset = off
	}
	return a.page(rec, offset), nil
}

// page returns the result with at most 500 conflicts from offset, within
// the response byte cap, and a cursor to the rest.
func (a *Applier) page(rec AppliedRecord, offset int) *agentv1.ApplyDNSClusterResponse {
	full := rec.Response
	resp := &agentv1.ApplyDNSClusterResponse{
		Generation: full.GetGeneration(), State: full.GetState(), Reason: full.GetReason(),
		AppliedZones: full.GetAppliedZones(), ConflictCount: full.GetConflictCount(), FailedZones: full.GetFailedZones(),
	}
	size := proto.Size(resp) + cursorFieldBytes
	i := offset
	for ; i < len(full.GetConflicts()) && i-offset < maxPageConflicts; i++ {
		c := full.GetConflicts()[i]
		n := protowire.SizeTag(7) + protowire.SizeBytes(proto.Size(c))
		if size+n > a.respCap && i > offset {
			break
		}
		resp.Conflicts = append(resp.Conflicts, c)
		size += n
	}
	if i < len(full.GetConflicts()) {
		resp.NextCursor = a.encodeCursor(rec.Generation, rec.Revision, i)
	}
	return resp
}

func (a *Applier) encodeCursor(gen, rev uint64, offset int) string {
	b := make([]byte, 0, cursorPayload+cursorMAC)
	b = binary.BigEndian.AppendUint64(b, gen)
	b = binary.BigEndian.AppendUint64(b, rev)
	b = binary.BigEndian.AppendUint32(b, uint32(offset)) // #nosec G115 -- offset is below the conflict count
	m := hmac.New(sha256.New, a.cursorKey[:])
	m.Write(b)
	return base64.RawURLEncoding.EncodeToString(m.Sum(b)[:cursorPayload+cursorMAC])
}

func (a *Applier) decodeCursor(cursor string) (gen, rev uint64, offset int, ok bool) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) != cursorPayload+cursorMAC {
		return 0, 0, 0, false
	}
	m := hmac.New(sha256.New, a.cursorKey[:])
	m.Write(raw[:cursorPayload])
	if !hmac.Equal(m.Sum(nil)[:cursorMAC], raw[cursorPayload:]) {
		return 0, 0, 0, false
	}
	return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:]), int(binary.BigEndian.Uint32(raw[16:])), true
}

// sanitizeText keeps printable ASCII, turns the newlines errors.Join puts
// between errors into "; ", replaces anything else with '?', and truncates
// to limit bytes.
func sanitizeText(s string, limit int) string {
	b := make([]byte, 0, min(len(s), limit))
	for i := 0; i < len(s) && len(b) < limit; i++ {
		switch c := s[i]; {
		case c == '\n':
			b = append(b, ';', ' ')
		case c < 0x20 || c > 0x7e:
			b = append(b, '?')
		default:
			b = append(b, c)
		}
	}
	return string(b[:min(len(b), limit)])
}

func normalizeZone(z string) string { return strings.ToLower(strings.TrimSuffix(z, ".")) }

// PrimaryTemplate names the template tenant primaries bind to: phc-primary
// once the primary policy is verified and while the role lasts, "" on a
// standalone node. An enrolled node whose policy is unverified or whose
// state is unreadable returns an error, so provisioning retries. It loads
// an immutable view and takes no lock: Knot calls it holding its
// configuration lock.
func (a *Applier) PrimaryTemplate() (string, error) {
	v := a.view.Load()
	if v.err != nil {
		return "", fmt.Errorf("dns cluster state unreadable: %w", v.err)
	}
	if !v.enrolled {
		return "", nil
	}
	return v.template, v.templateErr
}

// PublisherAddrs returns the active publisher addresses ACME must check
// and the generation they belong to. clustered is false on a standalone
// node. An enrolled node that is not READY, or cannot read its state,
// returns an error so issuance fails closed.
func (a *Applier) PublisherAddrs() (generation uint64, addrs []netip.Addr, clustered bool, err error) {
	v := a.view.Load()
	switch {
	case errors.Is(v.err, errStateUnavailable):
		return 0, nil, false, v.err
	case v.err != nil:
		return 0, nil, false, fmt.Errorf("dns cluster state unreadable: %w", v.err)
	case !v.enrolled:
		return 0, nil, false, nil
	case v.state == nodeStandaloneState:
		return v.pubGen, nil, false, nil
	case v.state != nodeReadyState:
		return 0, nil, false, fmt.Errorf("dns cluster node is %s: %s", v.state, v.reason)
	}
	return v.pubGen, slices.Clone(v.publishers), len(v.publishers) > 0, nil
}

// IsManaged reports whether zone is a tenant primary bound to the cluster
// primary template, or about to be. Unreadable ownership is an error.
func (a *Applier) IsManaged(zone string) (bool, error) {
	o, err := a.owned()
	if err != nil {
		return false, err
	}
	z := normalizeZone(zone)
	return slices.Contains(o.PrimaryZones, z) || slices.Contains(o.Pending.PrimaryZones, z), nil
}

// IsSecondary reports whether zone is an agent-owned secondary, including
// one being created or purged. Unreadable ownership is an error.
func (a *Applier) IsSecondary(zone string) (bool, error) {
	o, err := a.owned()
	if err != nil {
		return false, err
	}
	z := normalizeZone(zone)
	return slices.Contains(o.SecondaryZones, z) || slices.Contains(o.Pending.SecondaryZones, z) || slices.Contains(o.Purging, z), nil
}

func (a *Applier) owned() (OwnedObjects, error) {
	v := a.view.Load()
	if v.err != nil {
		return OwnedObjects{}, fmt.Errorf("dns cluster state unreadable: %w", v.err)
	}
	if a.st == nil {
		if v.enrolled {
			return OwnedObjects{}, errStateUnavailable
		}
		return OwnedObjects{}, nil
	}
	o, err := a.st.Owned()
	if err != nil {
		return OwnedObjects{}, fmt.Errorf("read dns cluster ownership: %w", err)
	}
	return o, nil
}

// csmInactiveReason marks a READY node whose CSM service stopped.
const csmInactiveReason = "csm service not active"

// Identity reports the node's DNS cluster identity and state for the
// heartbeat.
func (a *Applier) Identity(ctx context.Context) *panelv1.DNSClusterIdentity {
	p := a.prereq(ctx)
	a.checkCSMActive(ctx)
	id := &panelv1.DNSClusterIdentity{
		TlsPin:            p.Pin,
		KnotVersion:       p.KnotVersion,
		KnotTls:           p.KnotTLS,
		CsmTcpInAllow:     p.CSMTCPInAllow,
		CsmFirewallActive: p.CSMFirewallActive,
		CsmIpv6Filtering:  p.CSMIPv6Filtering,
	}
	v := a.view.Load()
	blocked := func(reason string) *panelv1.DNSClusterIdentity {
		if len(p.Missing) > 0 {
			reason += "; " + strings.Join(p.Missing, "; ")
		}
		id.State, id.Reason = nodeBlockedState, sanitizeText(reason, maxReasonBytes)
		return id
	}
	switch {
	case a.st == nil:
		return blocked(errStateUnavailable.Error())
	case v.err != nil:
		return blocked(v.reason)
	}
	desired, _, err := a.st.HighWater()
	if err != nil {
		return blocked("dns cluster state unreadable")
	}
	applied, err := a.st.Applied()
	if err != nil {
		return blocked("dns cluster state unreadable")
	}
	id.DesiredGeneration, id.AppliedGeneration = desired, applied.Generation
	id.CsmWarnings = slices.Clone(v.warnings)
	if !v.enrolled || v.state == nodeStandaloneState {
		id.State = nodeStandaloneState
		if len(p.Missing) > 0 {
			id.State, id.Reason = nodeMissingState, strings.Join(p.Missing, "; ")
		}
		return id
	}
	id.State, id.Reason = v.state, v.reason
	switch missing := blockingMissing(p); {
	case p.Pending:
		// The first probe since the agent started is still running.
		if v.state == nodeReadyState {
			id.State, id.Reason = nodeConfiguringState, strings.Join(p.Missing, "; ")
		}
	case len(missing) > 0 && len(p.Missing) > 0:
		id.State, id.Reason = nodeBlockedState, strings.Join(p.Missing, "; ")
	case len(p.Missing) > 0 && v.state == nodeReadyState:
		id.State, id.Reason = nodeDegradedState, strings.Join(p.Missing, "; ")
	}
	if id.State == nodeReadyState || id.State == nodeDegradedState {
		for _, addr := range v.listen {
			id.TlsListenAddresses = append(id.TlsListenAddresses, addr.String())
		}
	}
	id.Reason = sanitizeText(id.Reason, maxReasonBytes)
	return id
}

// checkCSMActive turns a READY node that admits DNS peers DEGRADED when its
// CSM service is not active. Only a complete verify pass, which restarts CSM
// and verifies its 853 rules, makes it READY again; until then issuance
// through PublisherAddrs fails closed. A check that cannot run changes
// nothing.
func (a *Applier) checkCSMActive(ctx context.Context) {
	observed := a.view.Load()
	if observed.err != nil || !observed.enrolled || observed.state != nodeReadyState || a.st == nil {
		return
	}
	// An unreadable record fails closed: CSM may admit peers.
	if peers, err := a.st.CSMPeers(); err == nil && len(peers) == 0 {
		return
	}
	if active, err := a.csm.Active(ctx); err != nil || active {
		return
	}
	// A verify pass can restart CSM while the command is in flight. Apply
	// its result only to the view it checked, under the view writer lock.
	a.vmu.Lock()
	defer a.vmu.Unlock()
	if a.view.Load() != observed {
		return
	}
	v := *observed
	v.state, v.reason, v.verified = nodeDegradedState, csmInactiveReason, 0
	a.view.Store(&v)
	a.log.Warn("dns cluster degraded", "reason", csmInactiveReason)
}
