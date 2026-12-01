package host

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

// The host cert bundles the agent's own hostname together with a
// mail.<domain> and mta-sts.<domain> SAN for every tenant domain. A
// tenant whose domain is not delegated yet cannot answer the HTTP-01
// challenge, and Let's Encrypt fails the whole order. The preflight must
// drop only those tenant names while keeping the primary hostname.
func TestPartitionResolvableSANs(t *testing.T) {
	resolves := func(names ...string) func(context.Context, string) error {
		ok := make(map[string]bool, len(names))
		for _, name := range names {
			ok[name] = true
		}
		return func(_ context.Context, hostname string) error {
			if ok[hostname] {
				return nil
			}
			return errors.New("does not resolve to this host")
		}
	}

	tests := []struct {
		name        string
		primary     string
		extra       []string
		resolves    func(context.Context, string) error
		wantKept    []string
		wantDropped []string
		wantErr     bool
	}{
		{
			name:        "undelegated tenant names are dropped",
			primary:     "srv1.example.net",
			extra:       []string{"mail.tenant.test", "mta-sts.tenant.test", "mail.live.test"},
			resolves:    resolves("srv1.example.net", "mail.live.test"),
			wantKept:    []string{"srv1.example.net", "mail.live.test"},
			wantDropped: []string{"mail.tenant.test", "mta-sts.tenant.test"},
		},
		{
			name:        "primary failure aborts instead of silently dropping it",
			primary:     "srv1.example.net",
			extra:       []string{"mail.live.test"},
			resolves:    resolves("mail.live.test"),
			wantDropped: nil,
			wantErr:     true,
		},
		{
			name:     "everything resolving keeps the full list",
			primary:  "srv1.example.net",
			extra:    []string{"mail.live.test", "mta-sts.live.test"},
			resolves: resolves("srv1.example.net", "mail.live.test", "mta-sts.live.test"),
			wantKept: []string{"srv1.example.net", "mail.live.test", "mta-sts.live.test"},
		},
		{
			name:     "duplicates are collapsed case insensitively",
			primary:  "srv1.example.net",
			extra:    []string{"mail.live.test", "MAIL.LIVE.TEST.", "SRV1.EXAMPLE.NET."},
			resolves: resolves("srv1.example.net", "mail.live.test"),
			wantKept: []string{"srv1.example.net", "mail.live.test"},
		},
		{
			name:     "no extra names",
			primary:  "srv1.example.net",
			resolves: resolves("srv1.example.net"),
			wantKept: []string{"srv1.example.net"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kept, dropped, err := partitionResolvableSANs(
				context.Background(), tc.primary, tc.extra, tc.resolves,
			)
			require.Equal(t, tc.wantErr, err != nil, "err = %v", err)
			assert.Equal(t, tc.wantKept, kept)
			assert.ElementsMatch(t, tc.wantDropped, mapKeysFromErrors(dropped))
			assert.NotContains(t, dropped, tc.primary)
		})
	}
}

// All names share one deadline and a bounded worker pool. Without both,
// a node with hundreds of tenant SANs can spend ten seconds on each name
// and leave the startup certificate goroutine stuck for minutes.
func TestPartitionResolvableSANsBoundsConcurrency(t *testing.T) {
	const extraCount = 2 * hostCertDNSPreflightWorkers
	require.Greater(t, hostCertDNSPreflightWorkers, 1)

	extra := make([]string, 0, extraCount)
	for i := range extraCount {
		extra = append(extra, fmt.Sprintf("mail.tenant-%d.test", i))
	}

	release := make(chan struct{})
	started := make(chan struct{}, len(extra)+1)
	var active atomic.Int32
	var maximum atomic.Int32
	resolver := func(ctx context.Context, _ string) error {
		current := active.Add(1)
		defer active.Add(-1)
		for {
			observed := maximum.Load()
			if current <= observed || maximum.CompareAndSwap(observed, current) {
				break
			}
		}
		started <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	done := make(chan error, 1)
	go func() {
		_, _, err := partitionResolvableSANs(context.Background(), "srv1.example.net", extra, resolver)
		done <- err
	}()

	for range hostCertDNSPreflightWorkers {
		select {
		case <-started:
		case <-time.After(time.Second):
			close(release)
			require.FailNow(t, "lookups did not run concurrently")
		}
	}
	select {
	case <-started:
		close(release)
		require.FailNow(t, "preflight exceeded its concurrency bound")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	require.NoError(t, <-done)
	assert.Equal(t, int32(hostCertDNSPreflightWorkers), maximum.Load())
}

func TestPartitionResolvableSANsHonorsOneOverallDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	resolver := func(ctx context.Context, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	}

	started := time.Now()
	_, _, err := partitionResolvableSANs(
		ctx,
		"srv1.example.net",
		[]string{"mail.one.test", "mail.two.test", "mail.three.test"},
		resolver,
	)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(started), time.Second)
}

// DAV used to run its own DNS check and was then sent through the tenant
// partitioner, so a transient second answer could drop a name that had
// just passed. The shared preflight must check every unique SAN once.
func TestHostCertSANPreflightChecksDAVOnce(t *testing.T) {
	primary := "srv1.example.net"
	cfg := &config.Config{DAV: config.DAVConfig{
		Enabled:      true,
		CertFile:     hostCertPath,
		KeyFile:      hostKeyPath,
		ACMEHostname: " DAV.Example.NET. ",
	}}
	sans, err := mergeDAVHostCertSANs([]string{primary, "mail.tenant.test"}, cfg, primary)
	require.NoError(t, err)

	var mu sync.Mutex
	calls := make(map[string]int)
	resolver := func(_ context.Context, hostname string) error {
		mu.Lock()
		calls[hostname]++
		mu.Unlock()
		return nil
	}

	kept, dropped, err := partitionResolvableSANs(context.Background(), primary, sans[1:], resolver)
	require.NoError(t, err)
	assert.Empty(t, dropped)
	assert.Equal(t, []string{primary, "mail.tenant.test", "dav.example.net"}, kept)
	assert.Equal(t, map[string]int{
		primary:            1,
		"mail.tenant.test": 1,
		"dav.example.net":  1,
	}, calls)
}

// DNS-only lookups bypass /etc/hosts. If a public DNS response itself
// contains loopback or any other non-local address, letting it pass can
// waste an ACME authorization and rate-limit budget.
func TestEvaluateHostResolution(t *testing.T) {
	local := map[string]struct{}{
		"203.0.113.10": {},
		"2001:db8::10": {},
	}

	tests := []struct {
		name    string
		addrs   []string
		wantErr bool
	}{
		{"public address matches a local interface", []string{"203.0.113.10"}, false},
		{"all public addresses match local interfaces", []string{"203.0.113.10", "2001:db8::10"}, false},
		{"IPv4-mapped local address matches", []string{"::ffff:203.0.113.10"}, false},
		{"loopback-only answer is rejected", []string{"127.0.1.1"}, true},
		{"loopback alongside a real address is rejected", []string{"127.0.1.1", "203.0.113.10"}, true},
		{"IPv6 loopback is rejected", []string{"::1"}, true},
		{"no answer at all", nil, true},
		{"malformed answer is rejected", []string{"not-an-ip"}, true},
		{"points at another host", []string{"198.51.100.7"}, true},
		{"one of several addresses points elsewhere", []string{"203.0.113.10", "198.51.100.7"}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := evaluateHostResolution("srv1.example.net", tc.addrs, local)
			require.Equal(t, tc.wantErr, err != nil, "err = %v", err)
		})
	}
}

func mapKeysFromErrors(values map[string]error) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}
