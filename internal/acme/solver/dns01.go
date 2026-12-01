package solver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"
	"time"
)

// DNS01 wraps a DNSProvider into lego's challenge.Provider interface.
type DNS01 struct {
	provider DNSProvider
	ctx      context.Context

	mu sync.Mutex
	// stopDeadline bounds every cleanup that runs after ctx ended.
	stopDeadline time.Time
}

// NewDNS01 returns a DNS-01 solver that delegates TXT record management
// to the given DNSProvider.
func NewDNS01(ctx context.Context, provider DNSProvider) *DNS01 {
	return &DNS01{provider: provider, ctx: ctx}
}

// Present adds the ACME challenge TXT record via the DNS provider. Record
// changes use the solver's context, not lego's, so they stop with the agent.
func (s *DNS01) Present(_ context.Context, domain, token, keyAuth string) error {
	fqdn, value := challengeRecord(domain, keyAuth)
	return s.provider.AddTXTRecord(s.ctx, fqdn, value)
}

// cleanupTimeout bounds one challenge record removal. After the agent
// stopped it bounds all removals of the issuance together, so a bundle of
// many names still ends well inside the service stop timeout. A value left
// in Knot is removed at the next start (Knot.RemoveLeftChallenges).
const cleanupTimeout = 5 * time.Second

// CleanUp removes the ACME challenge TXT record via the DNS provider. It
// runs after a timeout or cancellation too, so it gets its own bounded
// context rather than one that may already be done.
func (s *DNS01) CleanUp(_ context.Context, domain, token, keyAuth string) error {
	fqdn, value := challengeRecord(domain, keyAuth)
	ctx, cancel := s.cleanupContext()
	defer cancel()
	return s.provider.RemoveTXTRecord(ctx, fqdn, value)
}

func (s *DNS01) cleanupContext() (context.Context, context.CancelFunc) {
	base := context.WithoutCancel(s.ctx)
	if s.ctx.Err() == nil {
		return context.WithTimeout(base, cleanupTimeout)
	}
	s.mu.Lock()
	if s.stopDeadline.IsZero() {
		s.stopDeadline = time.Now().Add(cleanupTimeout)
	}
	deadline := s.stopDeadline
	s.mu.Unlock()
	return context.WithDeadline(base, deadline)
}

// Local reports whether the record is written to this node's Knot, whose
// DNS cluster publishers must all serve it before the CA validates.
func (s *DNS01) Local() bool {
	_, ok := s.provider.(*Knot)
	return ok
}

// DNS-01 propagation checks run every DNS01PollInterval for at most
// DNS01PropagationTimeout. The local Knot pre-check enforces the same window.
const (
	DNS01PropagationTimeout = 120 * time.Second
	DNS01PollInterval       = 5 * time.Second
)

// Timeout returns the timeout and interval for DNS-01 challenge propagation checks.
// Once the agent stops the interval is zero: lego sleeps one interval
// before each name's wait, and the pre-check ends the wait at once, so the
// remaining names of a bundle reach cleanup without that sleep.
func (s *DNS01) Timeout() (timeout, interval time.Duration) {
	if s.ctx.Err() != nil {
		return DNS01PropagationTimeout, 0
	}
	return DNS01PropagationTimeout, DNS01PollInterval
}

// challengeRecord computes the _acme-challenge FQDN and the base64url-encoded
// SHA-256 digest that forms the TXT record value.
func challengeRecord(domain, keyAuth string) (fqdn, value string) {
	fqdn = "_acme-challenge." + strings.TrimRight(domain, ".") + "."
	hash := sha256.Sum256([]byte(keyAuth))
	value = base64.RawURLEncoding.EncodeToString(hash[:])
	return fqdn, value
}
