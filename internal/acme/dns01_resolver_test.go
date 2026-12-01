package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lego's DNS-01 pre-check resolves the zone's authoritative nameserver
// hostname before querying it, and by default that resolution goes
// through the system resolver. On a Debian/Ubuntu host `hostnamectl`
// maps the machine's own FQDN to 127.0.1.1 in /etc/hosts, and Knot
// binds only the routable address, so a zone whose apex NS RRset names
// the host itself made every propagation check fail with
// "connection refused" against 127.0.1.1:53 -- and five of those in an
// hour trips Let's Encrypt's failed-authorization rate limit.
//
// Pointing lego at the upstream resolvers keeps the check on real DNS.
func TestDNS01OptionsUseConfiguredRecursiveNameservers(t *testing.T) {
	c := &Client{}
	assert.Nil(t, c.dns01Options(),
		"no configured resolvers must leave lego on its own defaults")

	c = &Client{recursiveNameservers: []string{"9.9.9.9:53"}}
	assert.Len(t, c.dns01Options(), 3,
		"configured resolvers must be checked without dialing authoritative hostnames")
}

func TestWithRecursiveNameserversIgnoresBlankEntries(t *testing.T) {
	c := NewClient(nil, "ops@example.com", "letsencrypt").
		WithRecursiveNameservers([]string{" 9.9.9.9:53 ", "", "   "})

	assert.Equal(t, []string{"9.9.9.9:53"}, c.recursiveNameservers)
	assert.Len(t, c.dns01Options(), 3)
}

// A resolver entry without a port is still a usable nameserver; lego
// expects host:port, so the port is filled in rather than dropped.
func TestWithRecursiveNameserversNormalizesAddresses(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "IPv4 without port", in: "9.9.9.9", want: "9.9.9.9:53"},
		{name: "IPv4 with port", in: "9.9.9.9:5353", want: "9.9.9.9:5353"},
		{name: "bare IPv6", in: "2620:fe::fe", want: "[2620:fe::fe]:53"},
		{name: "bracketed IPv6", in: "[2620:fe::fe]", want: "[2620:fe::fe]:53"},
		{name: "IPv6 with port", in: "[2620:fe::fe]:5353", want: "[2620:fe::fe]:5353"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(nil, "ops@example.com", "letsencrypt").
				WithRecursiveNameservers([]string{tc.in})

			assert.Equal(t, []string{tc.want}, c.recursiveNameservers)
		})
	}
}

func TestRecursiveNameserverConfigurationIsConcurrentSafe(t *testing.T) {
	c := NewClient(nil, "ops@example.com", "letsencrypt")
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		<-start
		for range 1_000 {
			c.WithRecursiveNameservers([]string{"9.9.9.9"})
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range 1_000 {
			opts := c.dns01Options()
			if len(opts) != 0 && len(opts) != 3 {
				t.Errorf("got partially configured DNS-01 options: %d", len(opts))
				return
			}
		}
	}()

	close(start)
	wg.Wait()
}

func TestExplicitEmptyRecursiveNameserversDisableDNS01(t *testing.T) {
	c := NewClient(nil, "ops@example.com", "letsencrypt").
		WithRecursiveNameservers(nil)

	cert, key, err := c.Issue(context.Background(), []string{"example.com"}, "dns-01", nil)
	require.EqualError(t, err, "configure DNS-01: no usable recursive nameservers")
	assert.Nil(t, cert)
	assert.Nil(t, key)
}

func TestInvalidRecursiveNameserverDisablesDNS01BeforeAccountAccess(t *testing.T) {
	tests := []struct {
		name   string
		server string
	}{
		{name: "empty host", server: ":53"},
		{name: "non-numeric port", server: "9.9.9.9:dns"},
		{name: "empty port", server: "9.9.9.9:"},
		{name: "zero port", server: "9.9.9.9:0"},
		{name: "port out of range", server: "9.9.9.9:65536"},
		{name: "hostname instead of address", server: "resolver.example:53"},
		{name: "malformed address", server: "9.9.9.9:53:extra"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(nil, "ops@example.com", "letsencrypt").
				WithRecursiveNameservers([]string{tc.server})

			cert, key, err := c.Issue(context.Background(), []string{"example.com"}, "dns-01", nil)
			require.ErrorContains(t, err, "configure DNS-01: invalid recursive nameserver")
			assert.Nil(t, cert)
			assert.Nil(t, key)
		})
	}
}

func TestLegoDNS01ResolverLockSerializesAccess(t *testing.T) {
	unlockFirst := lockLegoDNS01Resolver()
	secondStarted := make(chan struct{})
	secondAcquired := make(chan struct{})

	go func() {
		close(secondStarted)
		unlockSecond := lockLegoDNS01Resolver()
		close(secondAcquired)
		unlockSecond()
	}()

	<-secondStarted
	select {
	case <-secondAcquired:
		t.Fatal("second DNS-01 operation acquired the package-global resolver lock early")
	case <-time.After(20 * time.Millisecond):
	}

	unlockFirst()
	select {
	case <-secondAcquired:
	case <-time.After(time.Second):
		t.Fatal("second DNS-01 operation did not acquire the released resolver lock")
	}
}

// A resolver told not to recurse can only answer from cache, so a freshly
// written challenge record comes back SERVFAIL. Both 8.8.8.8 and 1.1.1.1 do
// this. lego v4's recursive check queried with RD=0; lego v5's requires
// every resolver to return the record.
//
// The pre-check therefore has to ask recursively itself.
func TestDNS01OptionsReplaceLegoRecursiveCheck(t *testing.T) {
	c := NewClient(nil, "ops@example.com", "letsencrypt").
		WithRecursiveNameservers([]string{"9.9.9.9:53"})

	challenge := dns01.NewChallenge(nil, nil, nil, c.dns01Options()...)
	preCheck := reflect.ValueOf(challenge).Elem().FieldByName("preCheck")
	require.True(t, preCheck.IsValid(), "lego Challenge no longer exposes the expected pre-check state")

	customCheck := preCheck.FieldByName("checkFunc")
	require.True(t, customCheck.IsValid(), "lego pre-check state no longer exposes checkFunc")
	assert.False(t, customCheck.IsNil(), "the recursive pre-check wrapper must be installed")
	assert.False(t, preCheck.FieldByName("requireRecursiveNssPropagation").Bool(),
		"lego's own recursive propagation check must remain disabled")
	assert.False(t, preCheck.FieldByName("requireAuthoritativeNssPropagation").Bool(),
		"the hostname-based authoritative propagation check must remain disabled")
}

func TestRecursiveTXTPreCheckAcceptsAnyResolverWithExpectedValue(t *testing.T) {
	const fqdn = "_acme-challenge.example.com."
	const want = "expected-value"

	lookup := func(_ context.Context, server, name string) ([]string, error) {
		assert.Equal(t, fqdn, name)
		if server == "192.0.2.2:53" {
			return []string{want}, nil
		}
		return nil, errors.New("unreachable")
	}

	check := recursiveTXTPreCheck([]string{"192.0.2.1:53", "192.0.2.2:53"}, lookup)
	ok, err := check(context.Background(), "example.com", fqdn, want, nil)

	require.NoError(t, err)
	assert.True(t, ok, "one working recursive resolver must not be blocked by a broken peer")
}

func TestRecursiveTXTPreCheckQueriesResolversConcurrently(t *testing.T) {
	const fqdn = "_acme-challenge.example.com."
	const want = "expected-value"

	fastStarted := make(chan struct{})
	lookup := func(_ context.Context, server, _ string) ([]string, error) {
		if server == "192.0.2.2:53" {
			close(fastStarted)
			return []string{want}, nil
		}

		select {
		case <-fastStarted:
			return nil, errors.New("slow resolver stopped")
		case <-time.After(2 * time.Second):
			return nil, errors.New("resolvers were queried serially")
		}
	}

	check := recursiveTXTPreCheck([]string{"192.0.2.1:53", "192.0.2.2:53"}, lookup)
	started := time.Now()
	ok, err := check(context.Background(), "example.com", fqdn, want, nil)

	require.NoError(t, err)
	assert.True(t, ok)
	assert.Less(t, time.Since(started), time.Second,
		"a slow resolver must not starve a healthy resolver in the same probe")
}

func TestRecursiveTXTPreCheckReturnsUsefulRetryErrors(t *testing.T) {
	const fqdn = "_acme-challenge.example.com."
	const want = "expected-value"
	unreachable := errors.New("network unreachable")

	tests := []struct {
		name      string
		lookup    txtLookup
		wantError string
		errorIs   error
	}{
		{
			name: "lagging resolver",
			lookup: func(context.Context, string, string) ([]string, error) {
				return []string{"stale-value"}, nil
			},
			wantError: "resolver 192.0.2.1:53 did not return the expected TXT record",
		},
		{
			name: "unreachable resolver",
			lookup: func(context.Context, string, string) ([]string, error) {
				return nil, unreachable
			},
			wantError: "resolver 192.0.2.1:53: network unreachable",
			errorIs:   unreachable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			check := recursiveTXTPreCheck([]string{"192.0.2.1:53"}, tc.lookup)

			ok, err := check(context.Background(), "example.com", fqdn, want, nil)

			assert.False(t, ok)
			require.ErrorContains(t, err, tc.wantError)
			if tc.errorIs != nil {
				assert.ErrorIs(t, err, tc.errorIs)
			}
		})
	}
}

// shortPropagation is a DNS-01 provider whose propagation wait ends quickly.
type shortPropagation struct{}

func (shortPropagation) Present(context.Context, string, string, string) error { return nil }
func (shortPropagation) CleanUp(context.Context, string, string, string) error { return nil }
func (shortPropagation) Timeout() (timeout, interval time.Duration) {
	return 100 * time.Millisecond, 5 * time.Millisecond
}

func TestRecursiveTXTPreCheckErrorSurvivesLegoRetryTimeout(t *testing.T) {
	// The challenge name is fixed; skip lego's live CNAME lookup.
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	unreachable := errors.New("network unreachable")
	var attempts atomic.Int64
	check := recursiveTXTPreCheck([]string{"192.0.2.1:53"},
		func(context.Context, string, string) ([]string, error) {
			attempts.Add(1)
			return nil, unreachable
		})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := newFakeACME(t)
	core, err := api.New(ca.Client(), "", ca.URL+"/dir", "", key)
	require.NoError(t, err)

	challenge := dns01.NewChallenge(core, nil, shortPropagation{}, dns01.WrapPreCheck(check))
	err = challenge.Solve(context.Background(), legoacme.Authorization{
		Identifier: legoacme.Identifier{Type: "dns", Value: "example.com"},
		Challenges: []legoacme.Challenge{{Type: "dns-01", Token: "token"}},
	})

	require.ErrorContains(t, err, "dns01: time limit exceeded: last error:")
	assert.ErrorIs(t, err, unreachable)
	assert.Greater(t, attempts.Load(), int64(1), "resolver errors must remain retryable")
}

// lego follows challenge CNAMEs through its package-global DNS client before
// the pre-check runs. Issuance points that client at the configured
// resolvers, as lego v4's AddRecursiveNameservers option did.
func TestLegoDNS01ResolversFollowConfiguredServers(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(r)
		if q := r.Question[0]; q.Qtype == dns.TypeCNAME && q.Name == "_acme-challenge.example.com." {
			reply.Answer = append(reply.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: "delegated.example.net.",
			})
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })

	unlock := lockLegoDNS01Resolver()
	previous := dns01.DefaultClient()
	defer func() {
		dns01.SetDefaultClient(previous)
		unlock()
	}()

	useLegoDNS01Resolvers([]string{conn.LocalAddr().String()})
	info := dns01.GetChallengeInfo(context.Background(), "example.com", "token.thumbprint")

	assert.Equal(t, "delegated.example.net.", info.EffectiveFQDN,
		"lego must follow challenge CNAMEs through the configured resolvers")
}

func TestRecursiveTXTQueryRequestsRecursion(t *testing.T) {
	msg := newRecursiveTXTQuery("_acme-challenge.example.com")

	assert.True(t, msg.RecursionDesired)
	require.NotNil(t, msg.IsEdns0(), "the UDP query should advertise a larger response buffer")
	require.Len(t, msg.Question, 1)
	assert.Equal(t, "_acme-challenge.example.com.", msg.Question[0].Name)
	assert.Equal(t, uint16(dns.TypeTXT), msg.Question[0].Qtype)
}

func TestLookupTXTRecursiveRetriesTruncatedResponseOverTCP(t *testing.T) {
	var networks []string
	exchange := func(_ context.Context, network string, msg *dns.Msg, server string) (*dns.Msg, error) {
		networks = append(networks, network)
		assert.Equal(t, "192.0.2.1:53", server)
		assert.True(t, msg.RecursionDesired)
		if network == "udp" {
			return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeSuccess, Truncated: true}}, nil
		}
		return &dns.Msg{
			MsgHdr: dns.MsgHdr{Rcode: dns.RcodeSuccess},
			Answer: []dns.RR{&dns.TXT{Txt: []string{"expected-", "value"}}},
		}, nil
	}

	records, err := lookupTXTRecursiveWithExchange(
		context.Background(), "192.0.2.1:53", "_acme-challenge.example.com.", exchange)

	require.NoError(t, err)
	assert.Equal(t, []string{"udp", "tcp"}, networks)
	assert.Equal(t, []string{"expected-value"}, records)
}

func TestLookupTXTRecursiveAddsExchangeErrorContext(t *testing.T) {
	exchangeErr := errors.New("exchange failed")
	tests := []struct {
		name      string
		exchange  dnsExchange
		wantError string
	}{
		{
			name: "UDP exchange",
			exchange: func(context.Context, string, *dns.Msg, string) (*dns.Msg, error) {
				return nil, exchangeErr
			},
			wantError: "exchange recursive TXT query over UDP",
		},
		{
			name: "TCP retry",
			exchange: func(_ context.Context, network string, _ *dns.Msg, _ string) (*dns.Msg, error) {
				if network == "udp" {
					return &dns.Msg{MsgHdr: dns.MsgHdr{Truncated: true}}, nil
				}
				return nil, exchangeErr
			},
			wantError: "exchange truncated recursive TXT query over TCP",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := lookupTXTRecursiveWithExchange(
				context.Background(), "192.0.2.1:53", "_acme-challenge.example.com.", tc.exchange)

			require.ErrorContains(t, err, tc.wantError)
			assert.ErrorIs(t, err, exchangeErr)
		})
	}
}

func TestTXTValuesJoinCharacterStrings(t *testing.T) {
	tests := []struct {
		name string
		txt  []string
		want string
	}{
		{name: "single character-string", txt: []string{"expected-value"}, want: "expected-value"},
		{name: "split character-strings", txt: []string{"expected-", "value"}, want: "expected-value"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reply := &dns.Msg{Answer: []dns.RR{
				&dns.TXT{Txt: tc.txt},
			}}

			assert.Equal(t, []string{tc.want}, txtValues(reply))
		})
	}
}

func TestLookupTXTRecursiveHonorsContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	started := time.Now()

	_, err := lookupTXTRecursive(ctx, "192.0.2.1:53", "_acme-challenge.example.com.")

	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(started), time.Second,
		"the context deadline must take precedence over the DNS client timeout")
}
