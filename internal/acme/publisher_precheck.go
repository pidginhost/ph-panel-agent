package acme

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/miekg/dns"

	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
)

// publisherAddrs reports the DNS cluster generation, the address of every
// active publisher, and whether the node is clustered. An error means the
// node is enrolled but cannot say (state unreadable, configuring or
// degraded): issuance through local Knot must wait.
type publisherAddrs func() (generation uint64, addrs []netip.Addr, clustered bool, err error)

const (
	// dnsPropagationTimeout is the DNS-01 provider's propagation window
	// (solver.DNS01.Timeout). The pre-check enforces it itself, since
	// lego's polling and probe time can run past its nominal timeout.
	dnsPropagationTimeout = solver.DNS01PropagationTimeout

	// publisherProbeConcurrency bounds the parallel authoritative probes.
	publisherProbeConcurrency = 8
)

// WithPublisherAddrs makes DNS-01 issuance through the local Knot solver
// also wait until every DNS cluster publisher serves the challenge value.
// Other DNS providers never call fn. Call it before the client is shared.
func (c *Client) WithPublisherAddrs(fn func() (uint64, []netip.Addr, bool, error)) *Client {
	c.publishers = fn
	return c
}

// publishersFor returns the publisher callback when p writes its records
// to this node's Knot, and nil otherwise.
func (c *Client) publishersFor(p challenge.Provider) publisherAddrs {
	local, ok := p.(interface{ Local() bool })
	if c.publishers == nil || !ok || !local.Local() {
		return nil
	}
	return c.publishers
}

// newDNS01PreCheck composes the single lego pre-check for local Knot
// challenges: today's check (the recursive resolvers, or lego's default
// without them) plus, on a clustered node, an authoritative answer with
// the exact value from every publisher address. Both run under one probe
// context. A round counts only if the publisher set it probed is still
// current afterwards and the challenge's propagation window has not
// closed; otherwise the wrapper answers false and lego polls again.
func newDNS01PreCheck(servers []string, publishers publisherAddrs, lookup txtLookup, exchange dnsExchange, now func() time.Time) dns01.WrapPreCheckFunc {
	var recursive dns01.WrapPreCheckFunc
	if len(servers) > 0 {
		recursive = recursiveTXTPreCheck(servers, lookup)
	}
	var mu sync.Mutex
	deadlines := map[string]time.Time{}
	deadline := func(fqdn, value string) time.Time {
		mu.Lock()
		defer mu.Unlock()
		key := strings.ToLower(fqdn) + " " + value
		d, ok := deadlines[key]
		if !ok {
			// lego's window opens with its first check of this value.
			d = now().Add(dnsPropagationTimeout)
			deadlines[key] = d
		}
		return d
	}

	return func(ctx context.Context, domain, fqdn, value string, check dns01.PreCheckFunc) (bool, error) {
		end := deadline(fqdn, value)
		remaining := end.Sub(now())
		if remaining <= 0 {
			// No answer from here on may lead to validation; lego keeps
			// the last failure for its timeout error.
			return false, nil
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		gen, addrs, clustered, err := publishers()
		if err != nil {
			return false, fmt.Errorf("dns cluster publishers: %w", err)
		}

		probeCtx, cancel := context.WithTimeout(ctx, min(dnsPreCheckTimeout, remaining))
		defer cancel()
		var (
			wg              sync.WaitGroup
			baseOK, pubOK   = false, true
			baseErr, pubErr error
		)
		wg.Go(func() {
			if recursive != nil {
				baseOK, baseErr = recursive(probeCtx, domain, fqdn, value, check)
				return
			}
			baseOK, baseErr = check(probeCtx, fqdn, value)
		})
		if clustered {
			wg.Go(func() { pubOK, pubErr = publisherTXTCheck(addrs, exchange)(probeCtx, fqdn, value) })
		}
		wg.Wait()

		if baseOK && baseErr != nil {
			// A configuration error stops lego at once, as before.
			return true, baseErr
		}
		if !baseOK || !pubOK {
			return false, errors.Join(baseErr, pubErr)
		}
		gen2, addrs2, clustered2, err := publishers()
		if err != nil {
			return false, fmt.Errorf("dns cluster publishers: %w", err)
		}
		if gen2 != gen || clustered2 != clustered || !slices.Equal(addrs2, addrs) {
			return false, fmt.Errorf("dns cluster publishers changed from generation %d to %d during the check; checking again", gen, gen2)
		}
		// Check after the final state read too: cancellation or expiry may
		// race with a successful DNS exchange or publisher lookup.
		if err := probeCtx.Err(); err != nil {
			return false, err
		}
		if !now().Before(end) {
			return false, nil
		}
		return true, nil
	}
}

// publisherTXTCheck asks every address on port 53, without recursion, for
// the TXT set at fqdn. Each must answer authoritatively with NOERROR and
// hold value (character-strings joined). One failure fails the round.
func publisherTXTCheck(addrs []netip.Addr, exchange dnsExchange) func(ctx context.Context, fqdn, value string) (bool, error) {
	return func(ctx context.Context, fqdn, value string) (bool, error) {
		errs := make([]error, len(addrs))
		slots := make(chan struct{}, publisherProbeConcurrency)
		var wg sync.WaitGroup
		for i, addr := range addrs {
			wg.Go(func() {
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					errs[i] = fmt.Errorf("publisher %s: %w", addr, ctx.Err())
					return
				}
				defer func() { <-slots }()
				errs[i] = probePublisher(ctx, netip.AddrPortFrom(addr, 53).String(), fqdn, value, exchange)
			})
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			return false, fmt.Errorf("publisher TXT check for %s: %w", fqdn, err)
		}
		return true, nil
	}
}

func probePublisher(ctx context.Context, server, fqdn, value string, exchange dnsExchange) error {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	msg.SetEdns0(4096, false)
	msg.RecursionDesired = false

	reply, err := exchange(ctx, "udp", msg, server)
	if err != nil {
		return fmt.Errorf("publisher %s: %w", server, err)
	}
	if reply != nil && reply.Truncated {
		if reply, err = exchange(ctx, "tcp", msg, server); err != nil {
			return fmt.Errorf("publisher %s over TCP: %w", server, err)
		}
	}
	switch {
	case reply == nil:
		return fmt.Errorf("publisher %s returned an empty response for %s", server, fqdn)
	case !reply.Response || reply.Opcode != dns.OpcodeQuery || reply.Truncated:
		return fmt.Errorf("publisher %s returned an invalid or incomplete response for %s", server, fqdn)
	case len(reply.Question) != 1 || !strings.EqualFold(reply.Question[0].Name, dns.Fqdn(fqdn)) ||
		reply.Question[0].Qtype != dns.TypeTXT || reply.Question[0].Qclass != dns.ClassINET:
		return fmt.Errorf("publisher %s returned a mismatched question for %s", server, fqdn)
	case reply.Rcode != dns.RcodeSuccess:
		return fmt.Errorf("publisher %s: %s for %s", server, dns.RcodeToString[reply.Rcode], fqdn)
	case !reply.Authoritative:
		return fmt.Errorf("publisher %s is not authoritative for %s", server, fqdn)
	}
	for _, rr := range reply.Answer {
		txt, ok := rr.(*dns.TXT)
		if ok && txt.Hdr.Class == dns.ClassINET && strings.EqualFold(txt.Hdr.Name, dns.Fqdn(fqdn)) && strings.Join(txt.Txt, "") == value {
			return nil
		}
	}
	return fmt.Errorf("publisher %s did not serve the expected TXT record for %s", server, fqdn)
}
