package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

const (
	pubFQDN  = "_acme-challenge.example.com."
	pubValue = "abcd"
)

var (
	pubA = netip.MustParseAddr("192.0.2.1")
	pubB = netip.MustParseAddr("192.0.2.2")
	pubC = netip.MustParseAddr("2001:db8::3")
)

// zoneServer answers authoritative TXT queries per publisher address.
type zoneServer struct {
	mu      sync.Mutex
	queries map[string]int // server -> count
	nets    []string       // networks in order
	reply   func(server string, q *dns.Msg) (*dns.Msg, error)
	txt     map[string][]string // fqdn -> values every publisher serves
}

func newZoneServer() *zoneServer {
	z := &zoneServer{queries: map[string]int{}, txt: map[string][]string{}}
	z.reply = z.serve
	return z
}

func (z *zoneServer) serve(_ string, q *dns.Msg) (*dns.Msg, error) {
	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative = true
	name := q.Question[0].Name
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, v := range z.txt[strings.ToLower(name)] {
		r.Answer = append(r.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{v}})
	}
	return r, nil
}

func (z *zoneServer) set(fqdn string, values ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.txt[strings.ToLower(fqdn)] = values
}

func (z *zoneServer) exchange(ctx context.Context, network string, msg *dns.Msg, server string) (*dns.Msg, error) {
	z.mu.Lock()
	z.queries[server]++
	z.nets = append(z.nets, network)
	reply := z.reply
	z.mu.Unlock()
	if msg.RecursionDesired {
		return nil, errors.New("publisher query must not request recursion")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return reply(server, msg)
}

func (z *zoneServer) count(server string) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.queries[server]
}

func txtReply(q *dns.Msg, aa bool, rcode int, chunks ...[]string) *dns.Msg {
	r := new(dns.Msg)
	r.SetRcode(q, rcode)
	r.Authoritative = aa
	for _, c := range chunks {
		r.Answer = append(r.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: c})
	}
	return r
}

func TestPublisherTXTCheck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(server string, q *dns.Msg) (*dns.Msg, error)
		ok    bool
		want  string
	}{
		{"every publisher authoritative with the value in chunks", func(_ string, q *dns.Msg) (*dns.Msg, error) {
			return txtReply(q, true, dns.RcodeSuccess, []string{"other"}, []string{"ab", "cd"}), nil
		}, true, ""},
		{"one publisher times out", func(s string, q *dns.Msg) (*dns.Msg, error) {
			if s == "192.0.2.2:53" {
				return nil, context.DeadlineExceeded
			}
			return txtReply(q, true, dns.RcodeSuccess, []string{"abcd"}), nil
		}, false, "192.0.2.2:53"},
		{"another value", func(_ string, q *dns.Msg) (*dns.Msg, error) {
			return txtReply(q, true, dns.RcodeSuccess, []string{"abc"}), nil
		}, false, "did not serve the expected TXT record"},
		{"SOA only", func(_ string, q *dns.Msg) (*dns.Msg, error) {
			r := txtReply(q, true, dns.RcodeSuccess)
			r.Ns = append(r.Ns, &dns.SOA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
				Ns: "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1})
			return r, nil
		}, false, "did not serve the expected TXT record"},
		{"not authoritative", func(_ string, q *dns.Msg) (*dns.Msg, error) {
			return txtReply(q, false, dns.RcodeSuccess, []string{"abcd"}), nil
		}, false, "not authoritative"},
		{"error rcode", func(_ string, q *dns.Msg) (*dns.Msg, error) {
			return txtReply(q, true, dns.RcodeNameError), nil
		}, false, "NXDOMAIN"},
		{"answer for another name", func(_ string, q *dns.Msg) (*dns.Msg, error) {
			r := txtReply(q, true, dns.RcodeSuccess)
			r.Answer = append(r.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: "other.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"abcd"}})
			return r, nil
		}, false, "did not serve the expected TXT record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := newZoneServer()
			z.reply = tc.reply
			ok, err := publisherTXTCheck([]netip.Addr{pubA, pubB, pubC}, z.exchange)(context.Background(), pubFQDN, pubValue)
			assert.Equal(t, tc.ok, ok)
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
			for _, s := range []string{"192.0.2.1:53", "192.0.2.2:53", "[2001:db8::3]:53"} {
				assert.Equal(t, 1, z.count(s), "every publisher address is queried on port 53")
			}
		})
	}
}

func TestPublisherTXTCheckRetriesTruncatedOverTCP(t *testing.T) {
	z := newZoneServer()
	z.reply = func(_ string, q *dns.Msg) (*dns.Msg, error) {
		r := txtReply(q, true, dns.RcodeSuccess)
		r.Truncated = true
		return r, nil
	}
	var nets []string
	var mu sync.Mutex
	exchange := func(ctx context.Context, network string, msg *dns.Msg, server string) (*dns.Msg, error) {
		mu.Lock()
		nets = append(nets, network)
		mu.Unlock()
		if network == "tcp" {
			return txtReply(msg, true, dns.RcodeSuccess, []string{"ab", "cd"}), nil
		}
		return z.exchange(ctx, network, msg, server)
	}
	ok, err := publisherTXTCheck([]netip.Addr{pubA}, exchange)(context.Background(), pubFQDN, pubValue)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, []string{"udp", "tcp"}, nets)
}

func TestPublisherTXTCheckRejectsMalformedReplies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*dns.Msg)
	}{
		{"query packet", func(r *dns.Msg) { r.Response = false }},
		{"wrong opcode", func(r *dns.Msg) { r.Opcode = dns.OpcodeUpdate }},
		{"missing question", func(r *dns.Msg) { r.Question = nil }},
		{"wrong question", func(r *dns.Msg) { r.Question[0].Name = "other.example.com." }},
		{"wrong question type", func(r *dns.Msg) { r.Question[0].Qtype = dns.TypeA }},
		{"wrong question class", func(r *dns.Msg) { r.Question[0].Qclass = dns.ClassCHAOS }},
		{"wrong answer class", func(r *dns.Msg) { r.Answer[0].Header().Class = dns.ClassCHAOS }},
		{"truncated TCP reply", func(r *dns.Msg) { r.Truncated = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exchange := func(_ context.Context, _ string, q *dns.Msg, _ string) (*dns.Msg, error) {
				r := txtReply(q, true, dns.RcodeSuccess, []string{pubValue})
				tc.mutate(r)
				return r, nil
			}
			ok, err := publisherTXTCheck([]netip.Addr{pubA}, exchange)(context.Background(), pubFQDN, pubValue)
			assert.False(t, ok)
			require.Error(t, err)
		})
	}
}

func TestPreCheckRechecksDeadlineAndCancellationAfterPublishers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		finish func(*fakeClock, context.CancelFunc)
	}{
		{"deadline", func(clock *fakeClock, _ context.CancelFunc) { clock.advance(dnsPropagationTimeout) }},
		{"cancelled", func(_ *fakeClock, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPreCheckEnv(t, nil, clusteredAt(1, pubA))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			publishers := func() (uint64, []netip.Addr, bool, error) {
				calls++
				if calls == 2 {
					tc.finish(e.clock, cancel)
				}
				return 1, []netip.Addr{pubA}, true, nil
			}
			check := newDNS01PreCheck(nil, publishers, nil, e.z.exchange, e.clock.now)
			ok, err := check(ctx, "example.com", pubFQDN, pubValue, e.legoDefault)
			assert.False(t, ok, "expired or cancelled rounds must not authorize validation")
			if ctx.Err() != nil {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestPublisherTXTCheckBoundsConcurrency(t *testing.T) {
	var running, peak atomic.Int64
	exchange := func(_ context.Context, _ string, msg *dns.Msg, _ string) (*dns.Msg, error) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		running.Add(-1)
		return txtReply(msg, true, dns.RcodeSuccess, []string{"abcd"}), nil
	}
	var addrs []netip.Addr
	for i := range 40 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	ok, err := publisherTXTCheck(addrs, exchange)(context.Background(), pubFQDN, pubValue)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.LessOrEqual(t, peak.Load(), int64(8))
}

// publishers is a scripted PublisherAddrs callback.
type publishers struct {
	mu    sync.Mutex
	calls int
	seq   []pubResult // one per call; the last repeats
}

type pubResult struct {
	gen       uint64
	addrs     []netip.Addr
	clustered bool
	err       error
}

func (p *publishers) fn() (uint64, []netip.Addr, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.seq[min(p.calls, len(p.seq)-1)]
	p.calls++
	return r.gen, slices.Clone(r.addrs), r.clustered, r.err
}

func (p *publishers) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func clusteredAt(gen uint64, addrs ...netip.Addr) pubResult {
	return pubResult{gen: gen, addrs: addrs, clustered: true}
}

type preCheckEnv struct {
	z         *zoneServer
	pubs      *publishers
	lookups   atomic.Int64
	lookupErr error
	defaults  atomic.Int64
	clock     *fakeClock
	check     dns01.WrapPreCheckFunc
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newPreCheckEnv(t *testing.T, servers []string, seq ...pubResult) *preCheckEnv {
	t.Helper()
	e := &preCheckEnv{z: newZoneServer(), pubs: &publishers{seq: seq}, clock: &fakeClock{t: time.Now()}}
	e.z.set(pubFQDN, pubValue)
	lookup := func(_ context.Context, _, fqdn string) ([]string, error) {
		e.lookups.Add(1)
		if e.lookupErr != nil {
			return nil, e.lookupErr
		}
		return []string{pubValue}, nil
	}
	e.check = newDNS01PreCheck(servers, e.pubs.fn, lookup, e.z.exchange, e.clock.now)
	return e
}

func (e *preCheckEnv) legoDefault(context.Context, string, string) (bool, error) {
	e.defaults.Add(1)
	return true, nil
}

func (e *preCheckEnv) run(ctx context.Context) (bool, error) {
	return e.check(ctx, "example.com", pubFQDN, pubValue, e.legoDefault)
}

var resolvers = []string{"203.0.113.53:53"}

func TestPreCheckRequiresRecursiveAndEveryPublisher(t *testing.T) {
	e := newPreCheckEnv(t, resolvers, clusteredAt(4, pubA, pubB))
	ok, err := e.run(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, int64(1), e.lookups.Load())
	assert.Zero(t, e.defaults.Load(), "configured resolvers replace lego's default check")
	assert.Equal(t, 1, e.z.count("192.0.2.1:53"))
	assert.Equal(t, 1, e.z.count("192.0.2.2:53"))

	e.z.set(pubFQDN, "stale")
	ok, err = e.run(context.Background())
	assert.False(t, ok)
	require.ErrorContains(t, err, "did not serve the expected TXT record")

	e.z.set(pubFQDN, pubValue)
	unreachable := errors.New("network unreachable")
	e.lookupErr = unreachable
	ok, err = e.run(context.Background())
	assert.False(t, ok)
	require.ErrorIs(t, err, unreachable, "recursive failures are kept")
}

func TestPreCheckWithoutResolversRunsLegoDefaultAndPublishers(t *testing.T) {
	e := newPreCheckEnv(t, nil, clusteredAt(4, pubA))
	ok, err := e.run(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, int64(1), e.defaults.Load(), "lego's own check runs")
	assert.Zero(t, e.lookups.Load())
	assert.Equal(t, 1, e.z.count("192.0.2.1:53"))

	e.z.set(pubFQDN)
	ok, err = e.run(context.Background())
	assert.False(t, ok, "the publisher check is required as well")
	require.Error(t, err)
}

func TestPreCheckStandaloneProbesNoPublisher(t *testing.T) {
	e := newPreCheckEnv(t, resolvers, pubResult{})
	ok, err := e.run(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, int64(1), e.lookups.Load())
	assert.Empty(t, e.z.queries)
}

func TestPreCheckFailsClosedOnClusterStateError(t *testing.T) {
	stateErr := errors.New("dns cluster node is DNS_CLUSTER_NODE_STATE_DEGRADED: drift")
	e := newPreCheckEnv(t, resolvers, pubResult{err: stateErr})
	ok, err := e.run(context.Background())
	assert.False(t, ok)
	require.ErrorIs(t, err, stateErr)
	assert.Zero(t, e.lookups.Load(), "nothing is probed without a publisher set")
	assert.Empty(t, e.z.queries)
}

func TestPreCheckFollowsThePublisherSetBetweenCalls(t *testing.T) {
	e := newPreCheckEnv(t, resolvers, clusteredAt(4, pubA), clusteredAt(4, pubA), clusteredAt(5, pubB))
	ok, err := e.run(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = e.run(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, 1, e.z.count("192.0.2.1:53"))
	assert.Equal(t, 1, e.z.count("192.0.2.2:53"), "the second call checks the new set")
}

func TestPreCheckRepeatsWhenTheGenerationChangesDuringARound(t *testing.T) {
	e := newPreCheckEnv(t, resolvers, clusteredAt(4, pubA), clusteredAt(5, pubA, pubB))
	ok, err := e.run(context.Background())
	assert.False(t, ok, "a round is accepted only against the set it probed")
	require.ErrorContains(t, err, "changed")

	ok, err = e.run(context.Background())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, 1, e.z.count("192.0.2.2:53"))
}

func TestPreCheckProbeContextIsFiveSeconds(t *testing.T) {
	e := newPreCheckEnv(t, resolvers, clusteredAt(1, pubA))
	var recursive, authoritative time.Duration
	e.z.reply = func(_ string, q *dns.Msg) (*dns.Msg, error) {
		return txtReply(q, true, dns.RcodeSuccess, []string{pubValue}), nil
	}
	// The pre-check runs these on its own goroutines, where require's
	// FailNow cannot stop the test: record and assert afterwards.
	lookup := func(ctx context.Context, _, _ string) ([]string, error) {
		if dl, ok := ctx.Deadline(); ok {
			recursive = time.Until(dl)
		}
		return []string{pubValue}, nil
	}
	exchange := func(ctx context.Context, network string, msg *dns.Msg, server string) (*dns.Msg, error) {
		if dl, ok := ctx.Deadline(); ok {
			authoritative = time.Until(dl)
		}
		return e.z.exchange(ctx, network, msg, server)
	}
	check := newDNS01PreCheck(resolvers, e.pubs.fn, lookup, exchange, time.Now)
	ok, err := check(context.Background(), "example.com", pubFQDN, pubValue, nil)
	require.NoError(t, err)
	assert.True(t, ok)
	for _, d := range []time.Duration{recursive, authoritative} {
		assert.LessOrEqual(t, d, 5*time.Second)
		assert.Greater(t, d, 4*time.Second)
	}
}

// The pre-check's window is the DNS-01 solver's propagation timeout.
func TestPreCheckWindowIsTheSolverTimeout(t *testing.T) {
	timeout, _ := solver.NewDNS01(context.Background(), nil).Timeout()
	assert.Equal(t, timeout, dnsPropagationTimeout)
}

func TestPreCheckNeverPassesAfterThePropagationDeadline(t *testing.T) {
	e := newPreCheckEnv(t, resolvers, clusteredAt(1, pubA))
	e.z.set(pubFQDN, "missing")
	ok, err := e.run(context.Background())
	assert.False(t, ok)
	require.Error(t, err)

	// The record shows up, but only after the window that started with the
	// first check: the wrapper must not let lego validate.
	e.z.set(pubFQDN, pubValue)
	e.clock.advance(dnsPropagationTimeout)
	ok, err = e.run(context.Background())
	assert.False(t, ok)
	require.NoError(t, err, "lego keeps the last real failure")

	// A probe round that ends past the deadline is not accepted either.
	f := newPreCheckEnv(t, resolvers, clusteredAt(1, pubA))
	f.z.reply = func(_ string, q *dns.Msg) (*dns.Msg, error) {
		f.clock.advance(dnsPropagationTimeout)
		return txtReply(q, true, dns.RcodeSuccess, []string{pubValue}), nil
	}
	ok, err = f.run(context.Background())
	assert.False(t, ok)
	require.NoError(t, err)

	// Another challenge value gets its own window.
	ok, err = e.check(context.Background(), "example.com", pubFQDN, "other", e.legoDefault)
	assert.False(t, ok)
	require.ErrorContains(t, err, "did not serve the expected TXT record")
}

// preCheckOf applies opts to a challenge and returns whether a pre-check
// wrapper was installed and the propagation requirements.
func preCheckOf(t *testing.T, opts ...dns01.ChallengeOption) (wrapped, recursive, authoritative bool) {
	t.Helper()
	pc := reflect.ValueOf(dns01.NewChallenge(nil, nil, nil, opts...)).Elem().FieldByName("preCheck")
	require.True(t, pc.IsValid())
	return !pc.FieldByName("checkFunc").IsNil(), pc.FieldByName("requireRecursiveNssPropagation").Bool(),
		pc.FieldByName("requireAuthoritativeNssPropagation").Bool()
}

func TestDNS01OptionsRegisterExactlyOneWrapper(t *testing.T) {
	p := (&publishers{seq: []pubResult{{}}}).fn
	for _, tc := range []struct {
		name    string
		servers []string
		pubs    func() (uint64, []netip.Addr, bool, error)
		n       int
		legoReq bool
	}{
		{"resolvers", resolvers, nil, 3, false},
		{"resolvers and publishers", resolvers, p, 3, false},
		{"publishers only", nil, p, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := dns01OptionsFor(context.Background(), tc.servers, tc.pubs)
			require.Len(t, opts, tc.n)
			wrappers := 0
			for _, o := range opts {
				if w, _, _ := preCheckOf(t, o); w {
					wrappers++
				}
			}
			assert.Equal(t, 1, wrappers)
			_, rec, auth := preCheckOf(t, opts...)
			assert.Equal(t, tc.legoReq, rec)
			assert.Equal(t, tc.legoReq, auth, "without resolvers lego's default check stays as it is")
		})
	}
	assert.Nil(t, dns01OptionsFor(context.Background(), nil, nil))
}

func TestPublishersApplyOnlyToTheLocalKnotSolver(t *testing.T) {
	pubs := &publishers{seq: []pubResult{clusteredAt(1, pubA)}}
	c := NewClient(nil, "ops@example.com", "letsencrypt").WithPublisherAddrs(pubs.fn)
	knot := solver.NewDNS01(context.Background(), solver.NewKnot(platform.NewMockExecutor()))
	cloudflare := solver.NewDNS01(context.Background(), solver.NewCloudflare("token"))

	assert.NotNil(t, c.publishersFor(knot))
	assert.Nil(t, c.publishersFor(cloudflare))
	assert.Nil(t, c.publishersFor(solver.NewHTTP01(nil)))
	assert.Nil(t, NewClient(nil, "ops@example.com", "letsencrypt").publishersFor(knot))
	assert.Zero(t, pubs.count(), "choosing the check reads no cluster state")
}

// legoRun drives lego's DNS-01 challenge (present, propagation wait,
// validation, cleanup) against the fake CA with the cluster pre-check.
type legoRun struct {
	t         *testing.T
	core      *api.Core
	records   *memoryZone
	z         *zoneServer
	pubs      *publishers
	clock     *fakeClock
	validated atomic.Int64
	lookupErr error
	solver    challenge.Provider
	check     dns01.WrapPreCheckFunc
}

// memoryZone is a DNS provider holding TXT values per owner.
type memoryZone struct{ z *zoneServer }

func (m memoryZone) AddTXTRecord(_ context.Context, fqdn, value string) error {
	m.z.mu.Lock()
	defer m.z.mu.Unlock()
	k := strings.ToLower(fqdn)
	m.z.txt[k] = append(m.z.txt[k], value)
	return nil
}

func (m memoryZone) RemoveTXTRecord(_ context.Context, fqdn, value string) error {
	m.z.mu.Lock()
	defer m.z.mu.Unlock()
	k := strings.ToLower(fqdn)
	m.z.txt[k] = slices.DeleteFunc(m.z.txt[k], func(v string) bool { return v == value })
	return nil
}

func (memoryZone) Name() string { return "memory" }

// quickPropagation shortens the provider's polling for tests; the
// pre-check keeps its own 120 s window on the fake clock.
type quickPropagation struct{ *solver.DNS01 }

func (quickPropagation) Timeout() (timeout, interval time.Duration) {
	return 300 * time.Millisecond, 5 * time.Millisecond
}

func newLegoRun(t *testing.T, seq ...pubResult) *legoRun {
	t.Helper()
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := newFakeACME(t)
	core, err := api.New(ca.Client(), "", ca.URL+"/dir", "", key)
	require.NoError(t, err)
	r := &legoRun{t: t, core: core, z: newZoneServer(), pubs: &publishers{seq: seq}, clock: &fakeClock{t: time.Now()}}
	r.records = &memoryZone{z: r.z}
	r.solver = quickPropagation{solver.NewDNS01(context.Background(), r.records)}
	lookup := func(_ context.Context, _, fqdn string) ([]string, error) {
		if r.lookupErr != nil {
			return nil, r.lookupErr
		}
		r.z.mu.Lock()
		defer r.z.mu.Unlock()
		return slices.Clone(r.z.txt[strings.ToLower(fqdn)]), nil
	}
	r.check = newDNS01PreCheck(resolvers, r.pubs.fn, lookup, r.z.exchange, r.clock.now)
	return r
}

func (r *legoRun) challenge() *dns01.Challenge {
	validate := func(context.Context, *api.Core, string, legoacme.Challenge) error {
		r.validated.Add(1)
		return nil
	}
	return dns01.NewChallenge(r.core, validate, r.solver,
		dns01.DisableAuthoritativeNssPropagationRequirement(),
		dns01.DisableRecursiveNSsPropagationRequirement(),
		dns01.WrapPreCheck(r.check))
}

func authz(token string, wildcard bool) legoacme.Authorization {
	return legoacme.Authorization{
		Identifier: legoacme.Identifier{Type: "dns", Value: "example.com"},
		Wildcard:   wildcard,
		Challenges: []legoacme.Challenge{{Type: "dns-01", Token: token}},
	}
}

func TestLegoValidatesOnlyAfterEveryPublisherServesBothValues(t *testing.T) {
	r := newLegoRun(t, clusteredAt(3, pubA, pubB))
	ch := r.challenge()
	apex, wildcard := authz("apex-token", false), authz("wildcard-token", true)
	require.NoError(t, ch.PreSolve(context.Background(), apex))
	require.NoError(t, ch.PreSolve(context.Background(), wildcard))
	require.Len(t, r.z.txt[pubFQDN], 2, "apex and wildcard values are served together")

	require.NoError(t, ch.Solve(context.Background(), apex))
	require.NoError(t, ch.Solve(context.Background(), wildcard))
	assert.Equal(t, int64(2), r.validated.Load())

	require.NoError(t, ch.CleanUp(context.Background(), apex))
	assert.Len(t, r.z.txt[pubFQDN], 1, "cleanup removes only its own value")
	require.NoError(t, ch.CleanUp(context.Background(), wildcard))
	assert.Empty(t, r.z.txt[pubFQDN])
}

func TestLegoNeverValidatesWhenTheCheckCannotPass(t *testing.T) {
	unreachable := errors.New("network unreachable")
	for _, tc := range []struct {
		name  string
		seq   []pubResult
		setup func(r *legoRun) context.Context
		want  string
		is    error
	}{
		{"publisher missing the record times out", []pubResult{clusteredAt(3, pubA, pubB)}, func(r *legoRun) context.Context {
			r.z.reply = func(s string, q *dns.Msg) (*dns.Msg, error) {
				if s == "192.0.2.2:53" {
					return txtReply(q, true, dns.RcodeSuccess), nil
				}
				return r.z.serve(s, q)
			}
			return context.Background()
		}, "192.0.2.2:53 did not serve the expected TXT record", nil},
		{"propagation deadline passed", []pubResult{clusteredAt(3, pubA)}, func(r *legoRun) context.Context {
			r.z.reply = func(s string, q *dns.Msg) (*dns.Msg, error) {
				r.clock.advance(dnsPropagationTimeout)
				return r.z.serve(s, q)
			}
			return context.Background()
		}, "time limit exceeded", nil},
		{"cancelled", []pubResult{clusteredAt(3, pubA)}, func(*legoRun) context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, "context canceled", nil},
		{"generation keeps changing", nil, func(r *legoRun) context.Context {
			r.pubs.seq = nil
			for g := range uint64(1000) {
				r.pubs.seq = append(r.pubs.seq, clusteredAt(g+1, pubA))
			}
			return context.Background()
		}, "changed", nil},
		{"node not ready", []pubResult{{err: errors.New("dns cluster node is DEGRADED")}}, func(*legoRun) context.Context {
			return context.Background()
		}, "dns cluster node is DEGRADED", nil},
		{"recursive resolver error is kept", []pubResult{clusteredAt(3, pubA)}, func(r *legoRun) context.Context {
			r.lookupErr = unreachable
			return context.Background()
		}, "network unreachable", unreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newLegoRun(t, tc.seq...)
			ch := r.challenge()
			a := authz("token", false)
			require.NoError(t, ch.PreSolve(context.Background(), a))
			ctx := tc.setup(r)
			err := ch.Solve(ctx, a)
			require.ErrorContains(t, err, tc.want)
			if tc.is != nil {
				require.ErrorIs(t, err, tc.is)
			}
			assert.Zero(t, r.validated.Load(), "the CA is never asked to validate")
			require.NoError(t, ch.CleanUp(ctx, a))
			assert.Empty(t, r.z.txt[pubFQDN])
		})
	}
}
