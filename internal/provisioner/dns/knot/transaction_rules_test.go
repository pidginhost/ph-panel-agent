package knot_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// knotTransactionRules models Knot 3.5: a configuration transaction cannot
// open beside any zone transaction, nor a second transaction on one zone.
// knotc reports the refusal on stdout.
type knotTransactionRules struct {
	mu         sync.Mutex
	conf       bool
	zones      map[string]bool
	violations []string
}

func (k *knotTransactionRules) Run(_ context.Context, _ string, args ...string) (platform.CmdResult, error) {
	k.mu.Lock()
	refuse := func() (platform.CmdResult, error) {
		k.violations = append(k.violations, strings.Join(args, " "))
		k.mu.Unlock()
		return platform.CmdResult{ExitCode: 1, Stdout: "error: (too many transactions)"}, nil
	}
	switch args[0] {
	case "conf-begin":
		if k.conf || len(k.zones) > 0 {
			return refuse()
		}
		k.conf = true
	case "conf-commit", "conf-abort":
		k.conf = false
	case "zone-begin":
		if k.conf || k.zones[args[1]] {
			return refuse()
		}
		k.zones[args[1]] = true
	case "zone-commit", "zone-abort":
		delete(k.zones, args[1])
	case "zone-status":
		k.mu.Unlock()
		return platform.CmdResult{Stdout: "[" + args[1] + "] role: master"}, nil
	}
	k.mu.Unlock()
	// Widen every transaction so concurrent callers overlap.
	time.Sleep(time.Millisecond)
	return platform.CmdResult{}, nil
}

// Configuration changes and record syncs for several tenants run at once,
// as concurrent tenant creates do. Knot must never see a conflicting begin.
func TestConcurrentTransactionsFollowKnotRules(t *testing.T) {
	rules := &knotTransactionRules{zones: make(map[string]bool)}
	p := knot.NewProvisioner(rules)
	records := []provisioner.DNSRecord{{Name: "@", Type: "A", Data: "192.0.2.10", TTL: 300}}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 8 {
		wg.Add(3)
		go func() {
			defer wg.Done()
			errs <- p.DeleteZone(t.Context(), fmt.Sprintf("removed%d.example.com", i))
		}()
		go func() {
			defer wg.Done()
			errs <- p.SyncRecords(t.Context(), fmt.Sprintf("tenant%d.example.com", i), records)
		}()
		go func() {
			defer wg.Done()
			// Two writers on one zone, as a record sync beside a DNS-01
			// challenge.
			errs <- p.SyncRecords(t.Context(), "shared.example.com", records)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Empty(t, rules.violations)
}
